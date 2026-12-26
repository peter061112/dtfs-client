//! CSI 1.9 controller and node services. Native mounts require live Spot attestation.
pub mod capabilities;
pub mod cgroup;
pub mod kernel;
pub mod registration;
pub mod shared_mount;
pub mod udsguard;
use kernel::KernelMount;
// Registry state must live on an independent durable local volume, not a DTFS PVC.
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, HashMap},
    ffi::OsString,
    future::Future,
    path::{Path, PathBuf},
    pin::Pin,
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, OnceLock,
    },
    time::{Duration, SystemTime, UNIX_EPOCH},
};
use tokio::{process::Command, sync::Mutex};
use tonic::{Request, Response, Status};
pub mod csi {
    tonic::include_proto!("csi.v1");
}
use csi::*;
type Reply<T> = Result<Response<T>, Status>;

#[derive(Clone, Serialize, Deserialize)]
struct VolumeRecord {
    id: String,
    name: String,
    path: String,
    capacity: i64,
    parameters: BTreeMap<String, String>,
    source: String,
    #[serde(default)]
    ready: bool,
}
#[derive(Clone, Serialize, Deserialize)]
struct SnapshotRecord {
    id: String,
    name: String,
    source_id: String,
    path: String,
    created: i64,
    size: i64,
    /// Local-first snapshot state (prd/snapshot-local-clone.md §4.3):
    /// LOCAL_ONLY | UPLOADING | READY | FAILED. Legacy records deserialize
    /// with an empty state and are treated as READY (they were synchronous and
    /// durable when written).
    #[serde(default)]
    state: String,
    #[serde(default)]
    pct: u8,
    #[serde(default)]
    local_first: bool,
    /// B11-C4 fail-closed marker: true only after the backend confirmed the
    /// snapshot is durable (`durable:true`: the checkpointed/S3-backed
    /// snapshot table). Legacy records written by the synchronous path before
    /// this field existed were durable when written, so a missing field
    /// deserializes to `true`; every new record states it explicitly.
    #[serde(default = "legacy_snapshot_durable")]
    durable: bool,
}
/// Legacy snapshot records predate the `durable` field and were synchronous
/// (the backend answered `durable:true` before the record was written).
fn legacy_snapshot_durable() -> bool {
    true
}
#[derive(Clone, Serialize, Deserialize)]
struct MountRecord {
    #[serde(default = "default_driver")]
    driver: String,
    #[serde(default)]
    parameters: BTreeMap<String, String>,
    volume_id: String,
    source: String,
    readonly: bool,
    kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    shared_mount_id: Option<String>,
}
impl MountRecord {
    fn owns_stage(
        &self,
        volume_id: &str,
        source: &str,
        driver: &str,
        parameters: &BTreeMap<String, String>,
    ) -> bool {
        self.kind == "stage"
            && self.volume_id == volume_id
            && self.source == source
            && self.driver == driver
            && &self.parameters == parameters
    }
}
#[derive(Default, Serialize, Deserialize)]
struct Registry {
    volumes: BTreeMap<String, VolumeRecord>,
    snapshots: BTreeMap<String, SnapshotRecord>,
    #[serde(default)]
    mounts: BTreeMap<String, MountRecord>,
    #[serde(default)]
    shared_mounts: BTreeMap<String, shared_mount::SharedMountRecord>,
}
#[derive(Clone)]
pub struct Driver {
    state: Arc<Mutex<Registry>>,
    state_file: PathBuf,
    endpoint: String,
    token: String,
    token_file: PathBuf,
    node_id: String,
    client_binary: PathBuf,
    http: reqwest::Client,
    /// H7: long-deadline client for durable control-plane operations.
    http_long: reqwest::Client,
    /// H6: keyed async locks. Volume/snapshot/path operations serialize only
    /// against the same key; the registry mutex itself is never held across
    /// an HTTP RPC or a mount subprocess.
    op_locks: Arc<std::sync::Mutex<HashMap<String, Arc<Mutex<()>>>>>,
    /// H6: throttle for refreshing pending local-first snapshot states.
    snapshot_refresh_ms: Arc<AtomicU64>,
    /// H5: set when a mount helper child ignored SIGKILL past the bounded
    /// reap window (a FUSE daemon in uninterruptible D state).  Mount-path
    /// RPCs then fail fast instead of queueing forever behind it; recovery is
    /// a daemonset restart.
    degraded: Arc<AtomicBool>,
    /// False for bind-only nodes: no DTFS HTTP endpoint/token is configured
    /// and every HTTP-dependent path fails with a clear precondition error.
    http_enabled: bool,
    kernel_mount: Option<KernelMount>,
    bind_profiles: Option<BTreeMap<String, String>>,
    driver_name: String,
    enabled_drivers: Option<Vec<String>>,
    shared_mount_root: Option<PathBuf>,
    default_cache_root: PathBuf,
    clientd_binary: Option<PathBuf>,
    clientd_bind_host: String,
    fuse_rpc_endpoint: Option<String>,
    cgroup_root: Option<PathBuf>,
    fuse_delegate_socket: Option<PathBuf>,
    _state_lock: Arc<std::fs::File>,
}
fn default_driver() -> String {
    "fuse".into()
}
fn matches_driver(driver: &str, filesystem: &str) -> bool {
    matches!(
        (driver, filesystem),
        ("fuse", "fuse.dtfs") | ("kernel", "dtfs") | ("bind", "dtfs" | "fuse.dtfs")
    )
}
fn is_dtfs(filesystem: &str) -> bool {
    filesystem == "dtfs" || filesystem == "fuse.dtfs"
}
fn invalid(s: &str) -> Status {
    Status::invalid_argument(s)
}
fn internal(e: impl std::fmt::Display) -> Status {
    Status::internal(e.to_string())
}
/// A3-29: atomically publish the registry. `Driver::open_inner` also calls
/// this at startup so the node registry file always exists — the operator's
/// delete gate treats a missing file as "possibly mounted" (fail closed), and
/// a node that never staged a volume would otherwise wedge every reclaim.
fn write_state_file(state_file: &Path, state: &Registry) -> Result<(), Status> {
    use std::io::Write;
    let parent = state_file
        .parent()
        .ok_or_else(|| internal("state parent missing"))?;
    std::fs::create_dir_all(parent).map_err(internal)?;
    let temp = state_file.with_extension("tmp");
    let mut out = std::fs::OpenOptions::new()
        .create(true)
        .truncate(true)
        .write(true)
        .open(&temp)
        .map_err(internal)?;
    out.write_all(&serde_json::to_vec(state).map_err(internal)?)
        .map_err(internal)?;
    out.sync_all().map_err(internal)?;
    std::fs::rename(&temp, state_file).map_err(internal)?;
    std::fs::File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(internal)
}
/// H5: how long a mount-helper child gets to honour SIGKILL before the node is
/// marked degraded and the child is handed to a background reaper.
const MOUNT_CHILD_KILL_WAIT: Duration = Duration::from_secs(10);
/// H7: durable control-plane operations (1M-file snapshot/clone/fsync/
/// remove_tree) legitimately run for minutes; they get their own deadline
/// instead of the 30 s metadata budget, and a client deadline is reported as
/// DEADLINE_EXCEEDED rather than "endpoint unreachable".
const LONG_RPC_TIMEOUT: Duration = Duration::from_secs(600);

fn map_rpc_send_error(e: reqwest::Error) -> Status {
    if e.is_timeout() {
        Status::deadline_exceeded("DTFS backend operation deadline exceeded")
    } else if e.is_connect() {
        Status::unavailable("DTFS endpoint unreachable")
    } else {
        Status::unavailable(format!("DTFS endpoint error: {e}"))
    }
}
/// H7: find a durable snapshot that outlived the client deadline in the
/// server listing, so a retry converges instead of resubmitting.
fn find_snapshot(rows: &Value, sid: &str, path: &str) -> Option<Value> {
    rows.as_array()?
        .iter()
        .find(|row| row["name"] == sid && row["path"] == path)
        .cloned()
}

/// H5: bound the kill/wait cycle so no RPC path (and no lock) can wait on a
/// child stuck in uninterruptible D state. On timeout the node is marked
/// degraded and a background reaper keeps waiting outside the request; the
/// mount-path RPCs then fail fast instead of queueing forever.
pub(crate) async fn reap_child_bounded(
    mut child: tokio::process::Child,
    degraded: Arc<AtomicBool>,
    label: String,
) {
    let _ = child.start_kill();
    match tokio::time::timeout(MOUNT_CHILD_KILL_WAIT, child.wait()).await {
        Ok(_) => {}
        Err(_) => {
            degraded.store(true, Ordering::SeqCst);
            eprintln!(
                "dtfs-csi: {label} ignored SIGKILL for {}s; node marked degraded (restart the daemonset to recover)",
                MOUNT_CHILD_KILL_WAIT.as_secs()
            );
            tokio::spawn(async move {
                let _ = child.wait().await;
                eprintln!("dtfs-csi: degraded {label} was finally reaped");
            });
        }
    }
}

/// RAII guard for spawned daemon `Child` handles until persisted into registry state
/// (`F-P0-12`). Guarantees early `?` error returns and future cancellations kill and reap
/// the daemon instead of leaking orphan processes or zombies.
struct ChildGuard {
    child: Option<tokio::process::Child>,
    degraded: Arc<AtomicBool>,
    label: String,
}

impl ChildGuard {
    fn new(child: tokio::process::Child, degraded: Arc<AtomicBool>, label: String) -> Self {
        Self {
            child: Some(child),
            degraded,
            label,
        }
    }

    fn id(&self) -> Option<u32> {
        self.child.as_ref().and_then(|c| c.id())
    }

    fn try_wait(&mut self) -> std::io::Result<Option<std::process::ExitStatus>> {
        match self.child.as_mut() {
            Some(c) => c.try_wait(),
            None => Ok(None),
        }
    }

    fn mark_exited(&mut self) {
        self.child = None;
    }

    fn disarm(mut self) -> Option<tokio::process::Child> {
        self.child.take()
    }

    async fn kill_and_reap(mut self) {
        if let Some(child) = self.child.take() {
            reap_child_bounded(child, self.degraded.clone(), self.label.clone()).await;
        }
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.child.take() {
            let _ = child.start_kill();
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let degraded = self.degraded.clone();
                let label = self.label.clone();
                handle.spawn(async move {
                    reap_child_bounded(child, degraded, label).await;
                });
            } else {
                let _ = child.try_wait();
            }
        }
    }
}
/// Map one `statvfs(3)` snapshot to the CSI usage entries (bytes + inodes).
///
/// `<mount>/df` is path-scoped when the node mount uses
/// `statfs_usage=path` (prd/csi-per-pv-df.md): the kernel answers statfs from
/// the queried dentry's subtree, so two `.csidata/<id8>` PV bind mounts under
/// one DTFS mount already return different `used` values here —
/// NodeGetVolumeStats needs no per-PV logic of its own, it reports exactly
/// what statvfs returns for the volume path.  Two-PV isolation is proven
/// end-to-end by the kernel VM gate (`tests/kernel/vm-srv`, `MARK:perpv-*`);
/// this mapping (including the saturating clamp) is unit-tested locally.
fn statvfs_volume_usage(s: &libc::statvfs) -> Vec<VolumeUsage> {
    let clamp = |a: u64, b: u64| -> i64 { a.saturating_mul(b).min(i64::MAX as u64) as i64 };
    vec![
        VolumeUsage {
            available: clamp(s.f_bavail, s.f_frsize),
            total: clamp(s.f_blocks, s.f_frsize),
            used: clamp(s.f_blocks.saturating_sub(s.f_bfree), s.f_frsize),
            unit: 1,
        },
        VolumeUsage {
            available: clamp(s.f_favail, 1),
            total: clamp(s.f_files, 1),
            used: clamp(s.f_files.saturating_sub(s.f_ffree), 1),
            unit: 2,
        },
    ]
}

fn required(s: &str, name: &str) -> Result<(), Status> {
    if s.is_empty() {
        Err(invalid(name))
    } else {
        Ok(())
    }
}
fn id(prefix: &str, name: &str) -> String {
    format!("{}-{:x}", prefix, Sha256::digest(name.as_bytes()))
}
/// `.csidata` PV layout (prd/csidata-pv-design.md): the system-reserved root
/// and its per-PV `[A-Za-z0-9]{8}` child directories carry the volume, while
/// legacy FUSE/kernel volumes keep the `vol-<sha256>` / `/volumes/...` model.
const CSIDATA_PREFIX: &str = "csidata:";
const CSIDATA_ROOT: &str = "/.csidata";
fn is_id8(s: &str) -> bool {
    s.len() == 8 && s.bytes().all(|b| b.is_ascii_alphanumeric())
}
fn csidata_id8(volume_id: &str) -> Option<&str> {
    volume_id.strip_prefix(CSIDATA_PREFIX).filter(|s| is_id8(s))
}
fn is_legacy_volume_id(volume_id: &str) -> bool {
    // Byte-for-byte the pre-csidata NodeStage rule: `vol-` plus 64 hex digits
    // (hex digits include uppercase; that historical acceptance is preserved).
    volume_id.len() == 68
        && volume_id.starts_with("vol-")
        && volume_id[4..].bytes().all(|b| b.is_ascii_hexdigit())
}
/// Backend root path for either CSI volume-handle form (legacy default `/volumes/<id>`).
fn volume_root(volume_id: &str) -> Option<String> {
    if let Some(id8) = csidata_id8(volume_id) {
        Some(format!("{CSIDATA_ROOT}/{id8}"))
    } else if is_legacy_volume_id(volume_id) {
        Some(format!("/volumes/{volume_id}"))
    } else {
        None
    }
}

/// Backend root path honoring SC-scoped exclusive kernel roots (`/volumes/sc-<slug>/<id>`).
fn volume_root_for_params(volume_id: &str, params: &BTreeMap<String, String>) -> Option<String> {
    if let Some(id8) = csidata_id8(volume_id) {
        return Some(format!("{CSIDATA_ROOT}/{id8}"));
    }
    if is_legacy_volume_id(volume_id) {
        let driver = params.get("driver").map(String::as_str).unwrap_or("fuse");
        let parent = shared_mount::shared_server_root_for_params(driver, params);
        return Some(format!("{parent}/{volume_id}"));
    }
    None
}
/// Draw an 8-character `[A-Za-z0-9]` id from the OS CSPRNG (62^8 space).
fn random_id8() -> Result<String, Status> {
    const ALPHABET: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut bytes = [0u8; 8];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut f| {
            use std::io::Read;
            f.read_exact(&mut bytes)
        })
        .map_err(internal)?;
    Ok(bytes
        .iter()
        .map(|b| ALPHABET[*b as usize % ALPHABET.len()] as char)
        .collect())
}
/// Canonical absolute path (`/a/b`): no empty or `.` components, no `..`,
/// no trailing slash, not the root.
fn canonical_absolute_path(path: &str) -> Option<String> {
    if !path.starts_with('/') || path.len() > 4096 || path.contains('\0') {
        return None;
    }
    let mut parts = Vec::new();
    for part in path.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            return None;
        }
        parts.push(part);
    }
    let cleaned = format!("/{}", parts.join("/"));
    (cleaned != "/").then_some(cleaned)
}

/// True when `base` is covered by a topmost `dtfs` or `fuse.dtfs` mount in
/// `/proc/self/mountinfo` (longest mountpoint prefix, ties broken by the LAST
/// matching entry for stacked mounts).
fn mountinfo_covers_dtfs(mountinfo: &str, base: &str) -> bool {
    let base = normalize_mount_path_lexical(base);
    let base = base.as_str();
    let mut best: Option<(usize, &str)> = None;
    for line in mountinfo.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() <= 5 {
            continue;
        }
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        let Some(fstype) = fields.get(separator + 1).copied() else {
            continue;
        };
        let mount_point = normalize_mount_path_lexical(&decode_mount(fields[4]));
        let covers = if mount_point == "/" {
            base.starts_with('/')
        } else {
            base == mount_point
                || base
                    .strip_prefix(mount_point.as_str())
                    .is_some_and(|rest| rest.starts_with('/'))
        };
        if covers {
            let len = mount_point.len();
            if best.map(|(best_len, _)| len >= best_len).unwrap_or(true) {
                best = Some((len, fstype));
            }
        }
    }
    best.map(|(_, fs)| is_dtfs(fs)).unwrap_or(false)
}

const DEFAULT_BIND_BASE: &str = "/srv/dtfs/.csidata";

pub fn is_valid_bind_profile_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

/// Parse administrator-owned `DTFS_CSI_BIND_PROFILES` (`name=/abs/path/.csidata,...`).
/// Rejects malformed entries, invalid names, non-canonical/traversal paths and duplicates.
pub fn parse_bind_profiles(raw: &str) -> Result<BTreeMap<String, String>, Status> {
    let mut profiles = BTreeMap::new();
    if raw.trim().is_empty() {
        return Ok(profiles);
    }
    for entry in raw.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            return Err(invalid("DTFS_CSI_BIND_PROFILES contains an empty entry"));
        }
        let (name, path) = entry.split_once('=').ok_or_else(|| {
            invalid("DTFS_CSI_BIND_PROFILES entries must be name=/abs/path")
        })?;
        let name = name.trim();
        let path = path.trim();
        if !is_valid_bind_profile_name(name) {
            return Err(invalid(&format!(
                "invalid bind profile name {name:?}; expected [A-Za-z0-9_-]{{1,64}}"
            )));
        }
        if canonical_absolute_path(path).as_deref() != Some(path) {
            return Err(invalid(&format!(
                "bind profile {name:?} path must be a canonical absolute non-root path"
            )));
        }
        if profiles.insert(name.to_owned(), path.to_owned()).is_some() {
            return Err(invalid(&format!(
                "duplicate bind profile name {name:?} in DTFS_CSI_BIND_PROFILES"
            )));
        }
    }
    Ok(profiles)
}

fn verify_bind_base_dir(base: &Path) -> Result<(), Status> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    // SAFETY: geteuid takes no arguments and has no memory effects.
    let owner = unsafe { libc::geteuid() };
    let metadata = std::fs::symlink_metadata(base).map_err(|error| {
        Status::failed_precondition(format!(
            "bind base {} is unavailable: {error}",
            base.display()
        ))
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Status::failed_precondition(
            "bind base must be a real directory",
        ));
    }
    if metadata.uid() != 0 && metadata.uid() != owner {
        return Err(Status::failed_precondition(
            "bind base must be administrator-owned",
        ));
    }
    if metadata.permissions().mode() & 0o777 != 0o700 {
        return Err(Status::failed_precondition(
            "bind base must have 0700 permissions",
        ));
    }
    Ok(())
}

#[derive(Debug)]
struct BindPlan {
    source: PathBuf,
}

fn bind_plan_from(
    volume_id: &str,
    subdir: &str,
    params: &BTreeMap<String, String>,
    env_base: Option<&str>,
    profiles: &BTreeMap<String, String>,
    mountinfo: &str,
) -> Result<BindPlan, Status> {
    let id8 = csidata_id8(volume_id)
        .ok_or_else(|| invalid("bind driver requires a csidata:<id8> volume id"))?;
    if params.contains_key("bind_profile") && params.contains_key("bind_base") {
        return Err(invalid("bind_profile and bind_base are mutually exclusive"));
    }
    let base = if let Some(profile_name) = params.get("bind_profile") {
        if !is_valid_bind_profile_name(profile_name) {
            return Err(invalid("bind_profile must match [A-Za-z0-9_-]{1,64}"));
        }
        profiles
            .get(profile_name)
            .map(String::as_str)
            .ok_or_else(|| {
                invalid(&format!(
                    "unknown bind_profile {profile_name:?}; not configured in DTFS_CSI_BIND_PROFILES"
                ))
            })?
    } else {
        params
            .get("bind_base")
            .map(String::as_str)
            .or(env_base)
            .unwrap_or(DEFAULT_BIND_BASE)
    };
    let base = canonical_absolute_path(base)
        .ok_or_else(|| invalid("bind_base must be a canonical absolute non-root path"))?;
    let namespace_root = format!("{CSIDATA_ROOT}/{id8}");
    let source = if subdir == namespace_root {
        Path::new(&base).join(id8)
    } else if let Some(rest) = subdir.strip_prefix(&format!("{base}/")) {
        if rest != id8 {
            return Err(invalid("bind subdir basename must be the volume id8"));
        }
        PathBuf::from(subdir)
    } else {
        return Err(invalid(
            "bind subdir must be /.csidata/<id8> or under bind_base",
        ));
    };
    if !mountinfo_covers_dtfs(mountinfo, &base) {
        return Err(Status::failed_precondition(
            "bind_base is not covered by a dtfs mount",
        ));
    }
    verify_bind_base_dir(Path::new(&base))?;
    let metadata = std::fs::symlink_metadata(&source).map_err(|error| {
        Status::failed_precondition(format!(
            "bind source {} is unavailable: {error}",
            source.display()
        ))
    })?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Status::failed_precondition(
            "bind source must be a real directory",
        ));
    }
    Ok(BindPlan { source })
}

fn bind_mount_argv(source: &Path, target: &Path) -> Vec<std::ffi::OsString> {
    vec![
        "--bind".into(),
        source.as_os_str().to_owned(),
        target.as_os_str().to_owned(),
    ]
}

fn bind_umount_argv(target: &Path) -> Vec<OsString> {
    vec!["umount".into(), target.as_os_str().to_owned()]
}

type ExecFuture<'a> = Pin<Box<dyn Future<Output = Result<(), Status>> + Send + 'a>>;

/// Injectable command executor for the bind data plane; tests assert argv and
/// failure handling without mounting anything.
trait CommandExec: Send + Sync {
    fn run<'a>(&'a self, argv: Vec<OsString>) -> ExecFuture<'a>;
}

struct SystemExec;

impl CommandExec for SystemExec {
    fn run<'a>(&'a self, argv: Vec<OsString>) -> ExecFuture<'a> {
        Box::pin(async move {
            let mut command = Command::new(&argv[0]);
            command.args(&argv[1..]).kill_on_drop(true);
            let status = tokio::time::timeout(Duration::from_secs(30), command.status())
                .await
                .map_err(|_| Status::deadline_exceeded("mount operation deadline exceeded"))?
                .map_err(internal)?;
            if status.success() {
                Ok(())
            } else {
                Err(internal(format!("mount operation exited {status}")))
            }
        })
    }
}

/// Run `mount --bind`, then require the target mountinfo entry to be the dtfs
/// filesystem. On a missing/wrong mount the bind is rolled back with umount.
async fn run_bind_mount(
    exec: &dyn CommandExec,
    plan: &BindPlan,
    target: &Path,
    probe: impl Fn(&Path) -> Result<Option<String>, Status>,
) -> Result<(), Status> {
    let mut argv = vec![OsString::from("mount")];
    argv.extend(bind_mount_argv(&plan.source, target));
    exec.run(argv).await?;
    if !probe(target)?
        .as_deref()
        .map(|filesystem| matches_driver("bind", filesystem))
        .unwrap_or(false)
    {
        let _ = exec.run(bind_umount_argv(target)).await;
        return Err(Status::failed_precondition(
            "bind mount did not produce a dtfs mount",
        ));
    }
    Ok(())
}

async fn run_bind_unmount(exec: &dyn CommandExec, target: &Path) -> Result<(), Status> {
    exec.run(bind_umount_argv(target)).await
}

fn volume(v: &VolumeRecord) -> Volume {
    Volume {
        capacity_bytes: v.capacity,
        volume_id: v.id.clone(),
        volume_context: v
            .parameters
            .clone()
            .into_iter()
            .chain([("subdir".into(), v.path.clone())])
            .collect(),
        content_source: if let Some(s) = v.source.strip_prefix("snapshot:") {
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: s.into(),
                    },
                )),
            })
        } else if let Some(s) = v
            .source
            .strip_prefix("/volumes/")
            .and_then(|rest| rest.rsplit('/').next())
            .filter(|seg| is_legacy_volume_id(seg))
        {
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Volume(
                    volume_content_source::VolumeSource {
                        volume_id: s.into(),
                    },
                )),
            })
        } else if let Some(id8) = v.source.strip_prefix("/.csidata/").filter(|s| is_id8(s)) {
            Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Volume(
                    volume_content_source::VolumeSource {
                        volume_id: format!("{CSIDATA_PREFIX}{id8}"),
                    },
                )),
            })
        } else {
            None
        },
        accessible_topology: vec![],
    }
}
/// B11-C4 fail-closed: a snapshot is ready only when the backend confirmed it
/// durable (`durable:true`) and its recorded state is READY. Legacy records
/// carry an empty state and were synchronously durable when written.
fn snapshot_durable_ready(s: &SnapshotRecord) -> bool {
    s.durable && (s.state.is_empty() || s.state == "READY")
}
/// Map a backend snapshot status/commit document onto the CSI record fields.
/// `durable` is the backend's own confirmation that the snapshot entered the
/// checkpointed/S3-backed table; a READY state without it is demoted to
/// UPLOADING so the list refresh keeps polling and `ready_to_use` stays false
/// instead of advertising a non-durable capture.
fn snapshot_status_fields(status: &Value) -> (String, u8, bool) {
    let backend_state = status["state"]
        .as_str()
        .filter(|state| !state.is_empty())
        .unwrap_or("LOCAL_ONLY");
    let pct = status["pct"].as_u64().unwrap_or(0).min(100) as u8;
    let durable = status["durable"] == true && backend_state == "READY";
    let state = if backend_state == "READY" && !durable {
        "UPLOADING".to_owned()
    } else {
        backend_state.to_owned()
    };
    (state, pct, durable)
}
/// B11-C4 restore gate: CreateVolume from a snapshot may only proceed when the
/// snapshot is durable. A local-only, uploading or failed capture has no
/// restorable point in time, so the restore fails closed instead of cloning
/// non-durable bytes and reporting success.
fn ensure_restorable_snapshot(s: &SnapshotRecord) -> Result<(), Status> {
    if snapshot_durable_ready(s) {
        return Ok(());
    }
    let state = if s.state.is_empty() {
        "UNKNOWN"
    } else {
        s.state.as_str()
    };
    Err(Status::failed_precondition(format!(
        "source snapshot {} is not ready (state={state}, durable={}); restore is refused until ready_to_use=true",
        s.id, s.durable
    )))
}
fn snapshot(s: &SnapshotRecord) -> Snapshot {
    Snapshot {
        size_bytes: s.size,
        snapshot_id: s.id.clone(),
        source_volume_id: s.source_id.clone(),
        creation_time: Some(prost_types::Timestamp {
            seconds: s.created,
            nanos: 0,
        }),
        // B11-C4: ready_to_use is true only after the backend confirmed the
        // snapshot durable; legacy synchronous records stay ready.
        ready_to_use: snapshot_durable_ready(s),
        group_snapshot_id: String::new(),
    }
}
fn parse_mount_group(raw: &str) -> Result<Option<u32>, Status> {
    if raw.is_empty() {
        return Ok(None);
    }
    if !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(invalid(
            "volume_mount_group must be a non-negative decimal gid",
        ));
    }
    raw.parse::<u32>()
        .map(Some)
        .map_err(|_| invalid("volume_mount_group must fit in a 32-bit gid"))
}

fn extract_mount_group(cap: &VolumeCapability) -> Result<Option<u32>, Status> {
    match &cap.access_type {
        Some(volume_capability::AccessType::Mount(m)) => parse_mount_group(&m.volume_mount_group),
        _ => Err(invalid("only dtfs filesystem volumes are supported")),
    }
}

fn is_readonly_capability(cap: &VolumeCapability) -> bool {
    cap.access_mode
        .as_ref()
        .map(|m| m.mode == 2 || m.mode == 3)
        .unwrap_or(false)
}

/// Apply CSI `volume_mount_group` (`fsGroup`) on the mounted volume root in O(1).
///
/// Advertised via `NodeServiceCapability.VOLUME_MOUNT_GROUP` so kubelet delegates
/// fsGroup ownership to the driver and skips recursive `SetVolumeOwnership` walks
/// across millions of cached files. Only the mount root directory is checked and
/// updated (at most 1 `chown` + 1 `chmod` syscall); newly created entries inherit
/// `gid` and `setgid` natively through DTFS core (`0o2000`).
fn apply_mount_group_o1(path: &Path, gid: u32) -> Result<(), Status> {
    use std::os::unix::fs::{MetadataExt, PermissionsExt};
    let meta = std::fs::symlink_metadata(path).map_err(internal)?;
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return Err(Status::failed_precondition(
            "volume mount target must be a real directory",
        ));
    }
    if meta.gid() != gid {
        std::os::unix::fs::chown(path, None, Some(gid)).map_err(internal)?;
    }
    let current_mode = meta.permissions().mode() & 0o7777;
    let desired_mode = current_mode | 0o2070;
    if current_mode != desired_mode {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(desired_mode))
            .map_err(internal)?;
    }
    Ok(())
}

fn capabilities(cs: &[VolumeCapability]) -> Result<(), Status> {
    if cs.is_empty() {
        return Err(invalid("volume_capabilities is required"));
    }
    for c in cs {
        match &c.access_type {
            Some(volume_capability::AccessType::Mount(m))
                if m.fs_type.is_empty() || m.fs_type == "dtfs" =>
            {
                if !m.mount_flags.is_empty() {
                    return Err(invalid(
                        "mount_flags are not supported; use driver parameters",
                    ));
                }
                parse_mount_group(&m.volume_mount_group)?;
            }
            _ => return Err(invalid("only dtfs filesystem volumes are supported")),
        }
        let mode = c.access_mode.as_ref().map(|m| m.mode).unwrap_or(0);
        if !(1..=5).contains(&mode) {
            return Err(invalid("access mode is required"));
        }
    }
    Ok(())
}
/// A01 mount-contract parameters (QA-001 A01). A volume may request the
/// fsync mode, the exclusive claim and the client cache profile through
/// StorageClass parameters or a pre-provisioned PV's volume attributes, and
/// the same values are published back in the volume context so Stage/Publish
/// and the PV can be reconciled.
///
/// Plain (`fsync`, `exclusive`, `cache_profile`/`cache-profile`) and
/// `dtfs.io/`-namespaced spellings are both accepted; a field given twice
/// through different spellings is rejected instead of silently picking one.
/// Absent fields keep today's behavior byte-identical (no extra mount flags).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct MountContract {
    fsync: Option<ContractFsync>,
    exclusive: Option<bool>,
    cache_profile: Option<ContractCacheProfile>,
    local_meta: Option<bool>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContractFsync {
    Durable,
    Memory,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ContractCacheProfile {
    Compat,
    IsolatedCache,
    IsolatedWriteback,
    MemoryFirst,
}

impl ContractFsync {
    fn as_str(self) -> &'static str {
        match self {
            Self::Durable => "durable",
            Self::Memory => "memory",
        }
    }
}

impl ContractCacheProfile {
    fn as_str(self) -> &'static str {
        match self {
            Self::Compat => "compat",
            Self::IsolatedCache => "isolated-cache",
            Self::IsolatedWriteback => "isolated-writeback",
            Self::MemoryFirst => "memory-first",
        }
    }
}

impl MountContract {
    /// Parse and value-check the contract fields present in `parameters`.
    fn parse(parameters: &BTreeMap<String, String>) -> Result<Self, Status> {
        fn pick<'a>(
            parameters: &'a BTreeMap<String, String>,
            keys: &[&str],
        ) -> Result<Option<&'a str>, Status> {
            let found: Vec<(&str, &str)> = keys
                .iter()
                .filter_map(|key| parameters.get(*key).map(|value| (*key, value.as_str())))
                .collect();
            match found.as_slice() {
                [] => Ok(None),
                [(_, value)] => Ok(Some(value)),
                duplicates => Err(invalid(&format!(
                    "duplicate mount-contract parameter {}; use one spelling",
                    duplicates
                        .iter()
                        .map(|(key, _)| format!("{key:?}"))
                        .collect::<Vec<_>>()
                        .join(", ")
                ))),
            }
        }
        let fsync = match pick(parameters, &["fsync", "dtfs.io/fsync"])? {
            None => None,
            Some("durable") => Some(ContractFsync::Durable),
            Some("memory") => Some(ContractFsync::Memory),
            Some(other) => {
                return Err(invalid(&format!(
                    "fsync must be durable or memory, not {other}"
                )))
            }
        };
        let exclusive = match pick(parameters, &["exclusive", "dtfs.io/exclusive"])? {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(invalid(&format!(
                    "exclusive must be true or false, not {other}"
                )))
            }
        };
        let cache_profile = match pick(
            parameters,
            &["cache_profile", "cache-profile", "dtfs.io/cache-profile"],
        )? {
            None => None,
            Some("compat") => Some(ContractCacheProfile::Compat),
            Some("isolated-cache") => Some(ContractCacheProfile::IsolatedCache),
            Some("isolated-writeback") => Some(ContractCacheProfile::IsolatedWriteback),
            Some("memory-first") => Some(ContractCacheProfile::MemoryFirst),
            Some(other) => {
                return Err(invalid(&format!(
                    "cache_profile must be compat, isolated-cache, isolated-writeback \
                     or memory-first, not {other}"
                )))
            }
        };
        let local_meta = match pick(parameters, &["local_meta"])? {
            None => None,
            Some("true") => Some(true),
            Some("false") => Some(false),
            Some(other) => {
                return Err(invalid(&format!(
                    "local_meta must be true or false, not {other}"
                )))
            }
        };
        Ok(Self {
            fsync,
            exclusive,
            cache_profile,
            local_meta,
        })
    }

    /// Reject field combinations the requested driver cannot honor. Every
    /// rejection names the parameter so a PVC stays Pending with an
    /// actionable event instead of failing late at NodeStage.
    fn validate_for_driver(&self, driver: &str, fuse_v2_explicit: bool) -> Result<(), Status> {
        if *self == Self::default() {
            return Ok(());
        }
        if driver == "bind" {
            return Err(invalid(
                "driver=bind cannot express fsync/exclusive/cache_profile/local_meta",
            ));
        }
        if driver == "kernel" {
            match self.cache_profile {
                Some(
                    profile @ (ContractCacheProfile::IsolatedCache
                    | ContractCacheProfile::IsolatedWriteback),
                ) => {
                    return Err(invalid(&format!(
                        "cache_profile={} requires driver=fuse",
                        profile.as_str()
                    )));
                }
                Some(ContractCacheProfile::MemoryFirst) => {
                    if self.fsync == Some(ContractFsync::Durable) {
                        return Err(invalid("cache_profile=memory-first requires fsync=memory"));
                    }
                    if self.exclusive == Some(false) {
                        return Err(invalid(
                            "cache_profile=memory-first requires exclusive=true",
                        ));
                    }
                }
                Some(ContractCacheProfile::Compat) | None => {}
            }
            return Ok(());
        }
        // FUSE is the default and the only remaining driver.
        if self.local_meta.is_some() {
            return Err(invalid("local_meta is a native kernel parameter"));
        }
        if self.cache_profile == Some(ContractCacheProfile::MemoryFirst) {
            return Err(invalid("cache_profile=memory-first requires driver=kernel"));
        }
        if self.fsync == Some(ContractFsync::Memory) {
            return Err(invalid(
                "fsync=memory is a kernel-only mode; FUSE profiles keep a durable fsync barrier",
            ));
        }
        if self.exclusive == Some(true)
            && !fuse_v2_explicit
            && self.cache_profile != Some(ContractCacheProfile::IsolatedWriteback)
        {
            return Err(invalid(
                "exclusive=true requires cache_profile=isolated-writeback on the FUSE driver",
            ));
        }
        Ok(())
    }

    /// `--fsync` value for the mount argv. The kernel driver owns the mode;
    /// FUSE keeps a durable barrier in every profile and its CLI rejects the
    /// flag, so an explicit durable request is honored without an argument.
    fn fsync_value(&self, driver: &str) -> Option<&'static str> {
        if driver != "kernel" {
            return None;
        }
        match (self.fsync, self.cache_profile) {
            (Some(mode), _) => Some(mode.as_str()),
            (None, Some(ContractCacheProfile::MemoryFirst)) => Some("memory"),
            (None, _) => None,
        }
    }

    /// `--exclusive` value for the mount argv; `memory-first` implies the
    /// exclusive claim the kernel cache-first mode is gated on.
    fn exclusive_value(&self, driver: &str) -> Option<&'static str> {
        if driver == "bind" {
            return None;
        }
        let implied =
            driver == "kernel" && self.cache_profile == Some(ContractCacheProfile::MemoryFirst);
        match self.exclusive.or(implied.then_some(true)) {
            Some(true) => Some("true"),
            Some(false) => Some("false"),
            None => None,
        }
    }

    /// `--cache-profile` value for the mount argv. Kernel profile selection
    /// is derived from fsync/exclusive by `dtfs_show_options`, so the flag is
    /// FUSE-only; `memory-first` on kernel is expressed by the two flags.
    fn cache_profile_value(&self, driver: &str) -> Option<&'static str> {
        if driver != "fuse" {
            return None;
        }
        self.cache_profile.map(ContractCacheProfile::as_str)
    }

    /// `--local-meta` value for the mount argv (kernel-only).
    fn local_meta_value(&self, driver: &str) -> Option<&'static str> {
        if driver != "kernel" {
            return None;
        }
        match self.local_meta {
            Some(true) => Some("true"),
            Some(false) => Some("false"),
            None => None,
        }
    }
}

const FUSE_V2_PARAMS: &[&str] = &[
    "fuse_engine",
    "data_plane",
    "clientd_addr",
    "rpc_endpoint",
    "cache_dir",
    "allow_other",
    "allow_weakened_fsync",
    "fuse_passthrough",
    "fuse_io_uring",
    "fuse_splice",
    "metrics_listen",
    "coherence_endpoint",
];

const FUSE_V2_ONLY_PARAMS: &[&str] = &[
    "clientd_addr",
    "cache_dir",
    "fuse_passthrough",
    "fuse_io_uring",
    "fuse_splice",
    "metrics_listen",
    "coherence_endpoint",
];

fn is_fuse_v2_params(p: &BTreeMap<String, String>) -> bool {
    p.get("driver").map(String::as_str).unwrap_or("fuse") == "fuse"
        && p.get("fuse_engine").map(String::as_str) != Some("legacy")
        && p.get("data_plane").map(String::as_str) != Some("legacy")
        && (matches!(p.get("fuse_engine").map(String::as_str), Some("v2" | "auto"))
            || matches!(
                p.get("data_plane").map(String::as_str),
                Some("embedded" | "clientd")
            )
            || FUSE_V2_ONLY_PARAMS.iter().any(|key| p.contains_key(*key)))
}

fn validate_parameters(p: &BTreeMap<String, String>) -> Result<(), Status> {
    for (k, v) in p {
        // CSI-reserved context keys injected by the external-provisioner and
        // kubelet (csi.storage.k8s.io/…, storage.kubernetes.io/…): not ours to
        // validate. Rejecting them failed every k8s volume at NodeStage with
        // "unsupported volume parameter" (B11 pod-io leg, 2026-11-20).
        if k.starts_with("csi.storage.k8s.io/") || k.starts_with("storage.kubernetes.io/") {
            continue;
        }
        match k.as_str() {
            "driver" if v == "fuse" || v == "kernel" || v == "bind" => {}
            "data_transport"
                if matches!(
                    v.as_str(),
                    "raw-http" | "raw-batch-http" | "raw-rw-batch-http"
                ) => {}
            "max_inflight" => {
                let inflight = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid max_inflight"))?;
                if !(1..=64).contains(&inflight) {
                    return Err(invalid("max_inflight must be 1..64"));
                }
            }
            "rpc_slots" => {
                let slots = v.parse::<u64>().map_err(|_| invalid("invalid rpc_slots"))?;
                if !(1..=64).contains(&slots) {
                    return Err(invalid("rpc_slots must be 1..64"));
                }
            }
            "cache_bytes" | "cache_memory_bytes" | "cache_disk_bytes" | "disk_cache_bytes"
            | "ram_read_bytes" | "ram_write_bytes" => {
                shared_mount::parse_byte_quantity(v)
                    .map_err(|msg| invalid(&msg))?;
            }
            "read_bps" | "write_bps" | "bandwidth_bps" | "link_capacity_bps" => {
                shared_mount::parse_rate_bps(v).map_err(|msg| invalid(&msg))?;
            }
            "list_entries" => {
                v.parse::<u64>()
                    .map_err(|_| invalid("invalid numeric volume parameter"))?;
            }
            "shared_mount" if v == "true" || v == "false" => {}
            "mount_key" => {
                if !shared_mount::is_valid_mount_key(v) {
                    return Err(invalid("mount_key must match [A-Za-z0-9._-]{1,64}"));
                }
            }
            "cache_path" => {
                if canonical_absolute_path(v).as_deref() != Some(v.as_str()) {
                    return Err(invalid(
                        "cache_path must be a canonical absolute non-root path",
                    ));
                }
            }
            "cpu_limit" => {
                cgroup::parse_cpu_limit_milli(v).map_err(|msg| invalid(&msg))?;
            }
            "max_conn_pool" => {
                let pool = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid max_conn_pool"))?;
                if !(1..=shared_mount::MAX_CONN_POOL_LIMIT).contains(&pool) {
                    return Err(invalid("max_conn_pool must be 1..=512"));
                }
            }
            "bos_max_concurrency" | "bos_pool_idle_per_host" => {
                let n = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid BOS pool parameter"))?;
                if !(1..=1024).contains(&n) {
                    return Err(invalid("BOS pool parameter must be 1..=1024"));
                }
            }
            "rpc_connections" => {
                let conns = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid rpc_connections"))?;
                if !(1..=64).contains(&conns) {
                    return Err(invalid("rpc_connections must be 1..=64"));
                }
            }
            "fuse_workers" => {
                let workers = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid fuse_workers"))?;
                if !(1..=32).contains(&workers) {
                    return Err(invalid("fuse_workers must be 1..=32"));
                }
            }
            "read_percent" | "write_percent" => {
                let percent = v
                    .parse::<u64>()
                    .map_err(|_| invalid("invalid percentage"))?;
                if percent > 100 {
                    return Err(invalid("percentage exceeds 100"));
                }
            }
            "csidata" if v == "true" || v == "false" => {}
            // FUSE v2 Direct-BOS StorageClass parameters (optional; omitted => byte-identical argv).
            "fuse_engine" => {
                if !matches!(v.as_str(), "auto" | "v2" | "legacy") {
                    return Err(invalid("fuse_engine must be auto, v2, or legacy"));
                }
            }
            "data_plane" => {
                if !matches!(v.as_str(), "auto" | "embedded" | "clientd" | "legacy") {
                    return Err(invalid(
                        "data_plane must be auto, embedded, clientd, or legacy",
                    ));
                }
            }
            "clientd_addr" => {
                v.parse::<std::net::SocketAddr>()
                    .map_err(|_| invalid("clientd_addr must be a valid IP:port SocketAddr"))?;
            }
            "rpc_endpoint" => {
                let valid = !v.is_empty()
                    && v.len() <= 512
                    && !v.chars().any(|c| c.is_whitespace() || c == '\0')
                    && match v.split_once("://") {
                        Some((scheme, rest)) => {
                            matches!(scheme, "http" | "https")
                                && !rest.trim_end_matches('/').is_empty()
                        }
                        None => !v.trim_end_matches('/').is_empty() && !v.contains('/'),
                    };
                if !valid {
                    return Err(invalid("invalid rpc_endpoint"));
                }
            }
            "cache_dir" => {
                if canonical_absolute_path(v).as_deref() != Some(v.as_str()) {
                    return Err(invalid(
                        "cache_dir must be a canonical absolute non-root path",
                    ));
                }
            }
            "allow_other" => {
                if !matches!(v.as_str(), "true" | "false") {
                    return Err(invalid("allow_other must be true or false"));
                }
            }
            "allow_weakened_fsync" => {
                if !matches!(v.as_str(), "true" | "false") {
                    return Err(invalid("allow_weakened_fsync must be true or false"));
                }
            }
            "fuse_passthrough" => {
                if !matches!(v.as_str(), "auto" | "on" | "off") {
                    return Err(invalid("fuse_passthrough must be auto, on, or off"));
                }
            }
            "fuse_io_uring" => {
                if !matches!(v.as_str(), "auto" | "on" | "off") {
                    return Err(invalid("fuse_io_uring must be auto, on, or off"));
                }
            }
            "fuse_splice" => {
                if !matches!(v.as_str(), "auto" | "on" | "off") {
                    return Err(invalid("fuse_splice must be auto, on, or off"));
                }
            }
            "metrics_listen" => {
                v.parse::<std::net::SocketAddr>()
                    .map_err(|_| invalid("metrics_listen must be a valid IP:port SocketAddr"))?;
            }
            "coherence_endpoint" => {
                if !matches!(v.as_str(), "off" | "none" | "false") {
                    let rest = v
                        .strip_prefix("http://")
                        .or_else(|| v.strip_prefix("https://"))
                        .unwrap_or(v.as_str());
                    if rest.is_empty()
                        || rest.contains("://")
                        || rest.chars().any(|c| c.is_whitespace() || c == '\0')
                        || !rest.contains(':')
                    {
                        return Err(invalid(
                            "coherence_endpoint must be off or a valid host:port / http(s)://host:port",
                        ));
                    }
                }
            }
            // A01 mount-contract parameters (QA-001 A01) plus kernel local_meta.
            // Values and driver combinations are checked by `MountContract` below.
            "fsync" | "dtfs.io/fsync" => {}
            "exclusive" | "dtfs.io/exclusive" => {}
            "cache_profile" | "cache-profile" | "dtfs.io/cache-profile" => {}
            "local_meta" => {}
            // `dtfs mount --driver kernel` does not accept --statfs-usage; fail
            // closed instead of silently dropping the parameter or passing an
            // unknown CLI flag.
            "statfs_usage" => {
                return Err(invalid(
                    "statfs_usage is not supported by the dtfs CLI (driver=kernel already scopes statfs to each PVC root_ino; driver=bind inherits statfs_usage from the host DTFS mount)",
                ));
            }
            // Host path of the kernel-stack reserved root; bind mounts source
            // `<bind_base>/<id8>` into the staging target.
            "bind_base" => {
                if canonical_absolute_path(v).as_deref() != Some(v.as_str()) {
                    return Err(invalid(
                        "bind_base must be a canonical absolute non-root path",
                    ));
                }
            }
            // Named host bind profile resolved against administrator-configured
            // DTFS_CSI_BIND_PROFILES (`name=/abs/path/.csidata,...`).
            "bind_profile" => {
                if !is_valid_bind_profile_name(v) {
                    return Err(invalid("bind_profile must match [A-Za-z0-9_-]{1,64}"));
                }
            }
            // v0.3.0 hard-limit, QoS & quota StorageClass parameters (supported on BOTH
            // driver=kernel (`dtfs.ko` + `dtfs-clientd`) and driver=fuse (`dtfs-fuse` v2)).
            "max_dirty_bytes" | "quota_bytes" | "max_rss_bytes" => {
                let n = shared_mount::parse_byte_quantity(v).map_err(|msg| invalid(&msg))?;
                if k == "max_dirty_bytes" && n == 0 {
                    return Err(invalid("max_dirty_bytes must be >= 1"));
                }
            }
            "read_bytes_per_sec" | "write_bytes_per_sec" => {
                shared_mount::parse_bytes_per_sec(v).map_err(|msg| invalid(&msg))?;
            }
            "max_cached_inodes" | "max_open_files" => {
                let n = v
                    .parse::<u64>()
                    .map_err(|_| invalid(&format!("invalid {k}")))?;
                if n == 0 {
                    return Err(invalid(&format!("{k} must be >= 1")));
                }
            }
            "read_iops" | "write_iops" | "quota_inodes" => {
                v.parse::<u64>()
                    .map_err(|_| invalid(&format!("invalid {k}")))?;
            }
            // Recorded in the volume context in this batch; the inline
            // provisioner consumes it when it creates the reflink clone.
            "snap-from" => {}
            _ => return Err(invalid("unsupported volume parameter")),
        }
    }
    let driver = p.get("driver").map(String::as_str).unwrap_or("fuse");
    if driver != "fuse" {
        if let Some(param) = FUSE_V2_PARAMS.iter().find(|key| p.contains_key(**key)) {
            return Err(invalid(&format!("{param} requires driver=fuse")));
        }
    } else {
        let fuse_engine = p.get("fuse_engine").map(String::as_str);
        let data_plane = p.get("data_plane").map(String::as_str);
        if fuse_engine == Some("v2") && data_plane == Some("legacy") {
            return Err(invalid("fuse_engine=v2 conflicts with data_plane=legacy"));
        }
        if fuse_engine == Some("legacy") && matches!(data_plane, Some("embedded" | "clientd")) {
            return Err(invalid(
                "fuse_engine=legacy conflicts with FUSE v2 data_plane",
            ));
        }
        if data_plane == Some("embedded") && p.contains_key("clientd_addr") {
            return Err(invalid(
                "clientd_addr cannot be used with data_plane=embedded",
            ));
        }
        if (fuse_engine == Some("legacy") || data_plane == Some("legacy"))
            && FUSE_V2_ONLY_PARAMS.iter().any(|key| p.contains_key(*key))
        {
            return Err(invalid(
                "FUSE v2 parameters conflict with legacy engine/data_plane",
            ));
        }
    }
    let fuse_v2_capable = is_fuse_v2_params(p);
    let contract = MountContract::parse(p)?;
    contract.validate_for_driver(driver, fuse_v2_capable)?;
    if p.contains_key("bind_profile") && p.contains_key("bind_base") {
        return Err(invalid("bind_profile and bind_base are mutually exclusive"));
    }
    if p.contains_key("bind_profile") && driver != "bind" {
        return Err(invalid("bind_profile requires driver=bind"));
    }
    if driver == "bind"
        && [
            "cache_bytes",
            "cache_memory_bytes",
            "cache_disk_bytes",
            "disk_cache_bytes",
            "ram_read_bytes",
            "ram_write_bytes",
            "cache_path",
            "cpu_limit",
            "max_conn_pool",
            "bos_max_concurrency",
            "bos_pool_idle_per_host",
            "bandwidth_bps",
        ]
        .iter()
        .any(|key| p.contains_key(*key))
    {
        return Err(invalid(
            "cache/rate/cpu/pool parameters are not supported with driver=bind",
        ));
    }
    for (primary, alias) in [
        ("cache_path", "cache_dir"),
        ("cache_disk_bytes", "disk_cache_bytes"),
        ("cache_memory_bytes", "cache_bytes"),
    ] {
        if let (Some(a), Some(b)) = (p.get(primary), p.get(alias)) {
            if a != b {
                return Err(invalid(&format!(
                    "{primary} and {alias} conflict; specify only one"
                )));
            }
        }
    }
    if driver != "fuse"
        && (p.contains_key("data_transport")
            || p.contains_key("max_inflight")
            || p.contains_key("rpc_connections")
            || p.contains_key("fuse_workers"))
    {
        return Err(invalid(
            "data_transport, max_inflight, rpc_connections and fuse_workers are FUSE parameters",
        ));
    }
    if driver == "kernel" {
        if let Some(cache) = p.get("cache_bytes").or_else(|| p.get("cache_memory_bytes")) {
            let cache = shared_mount::parse_byte_quantity(cache)
                .map_err(|_| invalid("invalid cache_bytes"))?;
            if !(4096..=1 << 40).contains(&cache) {
                return Err(invalid("kernel cache_bytes must be 4KiB..1TiB"));
            }
        }
    } else if p.contains_key("rpc_slots") {
        return Err(invalid("rpc_slots is a native kernel parameter"));
    }
    if p.get("csidata").map(String::as_str) == Some("true")
        && !(matches!(driver, "kernel" | "bind") || is_fuse_v2_params(p))
    {
        return Err(invalid(
            "csidata volumes require driver=kernel, driver=bind, or FUSE v2 (driver=fuse with fuse_engine=v2/data_plane=embedded)",
        ));
    }
    if (p.contains_key("read_percent") || p.contains_key("write_percent"))
        && p.get("link_capacity_bps")
            .and_then(|v| shared_mount::parse_rate_bps(v).ok())
            .unwrap_or(0)
            == 0
    {
        return Err(invalid(
            "percentage limits require explicit measured link_capacity_bps",
        ));
    }
    Ok(())
}

/// Propagate v0.3.0 hard-limit, QoS & quota StorageClass parameters from a raw parameter
/// map onto a `dtfs mount` command for BOTH `driver=kernel` and `driver=fuse`.
fn append_hard_limit_and_qos_params(cmd: &mut Command, params: &BTreeMap<String, String>) {
    if let Some(raw) = params.get("max_dirty_bytes") {
        if let Ok(v) = shared_mount::parse_byte_quantity(raw) {
            cmd.arg("--max-dirty-bytes").arg(v.to_string());
        }
    }
    if let Some(v) = params.get("max_cached_inodes") {
        cmd.arg("--max-cached-inodes").arg(v);
    }
    if let Some(v) = params.get("max_open_files") {
        cmd.arg("--max-open-files").arg(v);
    }
    if let Some(v) = params.get("read_iops") {
        cmd.arg("--max-read-iops").arg(v);
    }
    if let Some(v) = params.get("write_iops") {
        cmd.arg("--max-write-iops").arg(v);
    }
    if let Some(raw) = params.get("read_bytes_per_sec") {
        if let Ok(v) = shared_mount::parse_bytes_per_sec(raw) {
            cmd.arg("--max-read-bps").arg(v.to_string());
        }
    }
    if let Some(raw) = params.get("write_bytes_per_sec") {
        if let Ok(v) = shared_mount::parse_bytes_per_sec(raw) {
            cmd.arg("--max-write-bps").arg(v.to_string());
        }
    }
    if let Some(raw) = params.get("quota_bytes") {
        if let Ok(v) = shared_mount::parse_byte_quantity(raw) {
            cmd.arg("--quota-bytes").arg(v.to_string());
        }
    }
    if let Some(v) = params.get("quota_inodes") {
        cmd.arg("--quota-files").arg(v);
    }
    if let Some(raw) = params.get("max_rss_bytes") {
        if let Ok(v) = shared_mount::parse_byte_quantity(raw) {
            cmd.arg("--max-rss-bytes").arg(v.to_string());
        }
    }
}

/// Propagate v0.3.0 hard-limit, QoS & quota fields from `SharedMountSpec` onto a
/// `dtfs mount` command (shared-mount path, used for BOTH `driver=kernel` and `driver=fuse`).
fn append_shared_spec_hard_limit_args(
    cmd: &mut Command,
    spec: &shared_mount::SharedMountSpec,
) {
    if let Some(v) = spec.max_dirty_bytes {
        cmd.arg("--max-dirty-bytes").arg(v.to_string());
    }
    if let Some(v) = spec.max_cached_inodes {
        cmd.arg("--max-cached-inodes").arg(v.to_string());
    }
    if let Some(v) = spec.max_open_files {
        cmd.arg("--max-open-files").arg(v.to_string());
    }
    if let Some(v) = spec.read_iops {
        cmd.arg("--max-read-iops").arg(v.to_string());
    }
    if let Some(v) = spec.write_iops {
        cmd.arg("--max-write-iops").arg(v.to_string());
    }
    if let Some(v) = spec.read_bytes_per_sec {
        cmd.arg("--max-read-bps").arg(v.to_string());
    }
    if let Some(v) = spec.write_bytes_per_sec {
        cmd.arg("--max-write-bps").arg(v.to_string());
    }
    if let Some(v) = spec.quota_bytes {
        cmd.arg("--quota-bytes").arg(v.to_string());
    }
    if let Some(v) = spec.quota_inodes {
        cmd.arg("--quota-files").arg(v.to_string());
    }
    if let Some(v) = spec.max_rss_bytes {
        cmd.arg("--max-rss-bytes").arg(v.to_string());
    }
}

/// Apply v0.3.0 hard-limit & QoS fields from `SharedMountSpec` to a per-mount `dtfs-clientd`
/// JSON configuration object.
fn apply_shared_spec_to_clientd_json(
    cfg_json: &mut Value,
    spec: &shared_mount::SharedMountSpec,
) {
    if let Some(v) = spec.max_dirty_bytes {
        cfg_json["max_dirty_bytes_total"] = json!(v);
    }
    if let Some(v) = spec.read_iops {
        cfg_json["max_read_iops"] = json!(v);
    }
    if let Some(v) = spec.write_iops {
        cfg_json["max_write_iops"] = json!(v);
    }
    if let Some(v) = spec.read_bytes_per_sec {
        cfg_json["max_read_bytes_per_sec"] = json!(v);
    }
    if let Some(v) = spec.write_bytes_per_sec {
        cfg_json["max_write_bytes_per_sec"] = json!(v);
    }
    if let Some(v) = spec.max_rss_bytes {
        cfg_json["max_rss_bytes"] = json!(v);
    }
}

fn append_kernel_mount_args(
    cmd: &mut Command,
    contract: &MountContract,
    params: &BTreeMap<String, String>,
) {
    if let Some(slots) = params.get("rpc_slots") {
        cmd.arg("--rpc-slots").arg(slots);
    }
    if let Some(local_meta) = contract.local_meta_value("kernel") {
        cmd.arg("--local-meta").arg(local_meta);
    }
    append_hard_limit_and_qos_params(cmd, params);
}

/// Deterministic per-volume subdirectory under the StorageClass `cache_dir`
/// so multiple FUSE v2 PVCs on one node never wipe each other's `stage/` spill
/// files or collide on `cas/`.
fn scoped_fuse_v2_cache_dir(base: &str, volume_id: &str) -> String {
    let digest = format!("{:x}", Sha256::digest(volume_id.as_bytes()));
    format!("{}/{}", base.trim_end_matches('/'), &digest[..16])
}

/// Remove only the per-volume 16-hex subdirectory created under `base`.
fn cleanup_scoped_fuse_v2_cache_dir(base: &str, volume_id: &str) {
    let Some(canon_base) = canonical_absolute_path(base) else {
        return;
    };
    let scoped = PathBuf::from(scoped_fuse_v2_cache_dir(&canon_base, volume_id));
    if scoped.parent() != Some(Path::new(&canon_base)) {
        return;
    }
    match std::fs::remove_dir_all(&scoped) {
        Ok(()) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => {
            eprintln!(
                "dtfs-csi: warning: failed to remove per-volume FUSE v2 cache dir {} for {}: {err}",
                scoped.display(),
                volume_id
            );
        }
    }
}

fn append_fuse_transport_args(
    cmd: &mut Command,
    params: &BTreeMap<String, String>,
    volume_id: &str,
    default_rpc_endpoint: Option<&str>,
) {
    if let Some(transport) = params.get("data_transport") {
        cmd.arg("--data-transport").arg(transport);
    }
    if let Some(inflight) = params.get("max_inflight") {
        cmd.arg("--max-inflight").arg(inflight);
    }
    for (param, flag) in [
        ("fuse_engine", "--fuse-engine"),
        ("data_plane", "--data-plane"),
        ("clientd_addr", "--clientd-addr"),
    ] {
        if let Some(value) = params.get(param) {
            cmd.arg(flag).arg(value);
        }
    }
    if let Some(value) = params
        .get("rpc_endpoint")
        .map(String::as_str)
        .or(default_rpc_endpoint)
    {
        cmd.arg("--rpc-endpoint").arg(value);
    }
    if let Some(base) = params.get("cache_dir") {
        let scoped = scoped_fuse_v2_cache_dir(base, volume_id);
        cmd.arg("--cache-dir").arg(scoped);
    }
    // CSI FUSE mounts run in the node plugin while K8s pods frequently execute
    // as non-root UIDs; pass `--allow-other true` by default unless explicitly
    // disabled (`allow_other: "false"`).
    let allow_other = params
        .get("allow_other")
        .map(String::as_str)
        .unwrap_or("true");
    cmd.arg("--allow-other").arg(allow_other);
    for (param, flag) in [
        ("allow_weakened_fsync", "--allow-weakened-fsync"),
        ("fuse_passthrough", "--fuse-passthrough"),
        ("fuse_io_uring", "--fuse-io-uring"),
        ("fuse_splice", "--fuse-splice"),
        ("rpc_connections", "--rpc-connections"),
        ("fuse_workers", "--fuse-workers"),
        ("bos_max_concurrency", "--bos-max-concurrency"),
        ("bos_pool_idle_per_host", "--bos-pool-idle-per-host"),
    ] {
        if let Some(value) = params.get(param) {
            cmd.arg(flag).arg(value);
        }
    }
    // Never forward a static IP:port `metrics_listen` across multiple PVs on
    // the same node (PVC #2 would collide with EADDRINUSE). Only ephemeral `:0`
    // addresses are forwarded safely.
    if let Some(value) = params.get("metrics_listen") {
        match value.parse::<std::net::SocketAddr>() {
            Ok(addr) if addr.port() == 0 => {
                cmd.arg("--metrics-listen").arg(value);
            }
            Ok(_) => {
                eprintln!(
                    "dtfs-csi: ignoring static metrics_listen={value} for volume {volume_id} \
                     to prevent multi-PVC bind collisions (use :0 for ephemeral metrics ports)"
                );
            }
            Err(_) => {}
        }
    }
    if let Some(value) = params.get("coherence_endpoint") {
        cmd.arg("--coherence-endpoint").arg(value);
    }
    append_hard_limit_and_qos_params(cmd, params);
}

fn effective_rate(p: &BTreeMap<String, String>, direction: &str) -> Result<Option<u64>, Status> {
    let absolute = p
        .get(&format!("{direction}_bps"))
        .or_else(|| p.get("bandwidth_bps"))
        .map(|v| shared_mount::parse_rate_bps(v).map_err(|_| invalid("invalid rate")))
        .transpose()?;
    let percentage = p
        .get(&format!("{direction}_percent"))
        .map(|v| -> Result<u64, Status> {
            let percent = v
                .parse::<u64>()
                .map_err(|_| invalid("invalid percentage"))?;
            let capacity = p
                .get("link_capacity_bps")
                .ok_or_else(|| invalid("missing link capacity"))
                .and_then(|raw| {
                    shared_mount::parse_rate_bps(raw).map_err(|_| invalid("invalid link capacity"))
                })?;
            Ok(((capacity as u128) * (percent as u128) / 100) as u64)
        })
        .transpose()?;
    Ok(match (absolute, percentage) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, None) => a,
        (None, b) => b,
    })
}
impl Driver {
    pub fn open(
        state_file: PathBuf,
        endpoint: String,
        token_file: PathBuf,
        node_id: String,
        client_binary: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open_inner(
            state_file,
            Some(endpoint),
            Some(token_file),
            node_id,
            client_binary,
        )
    }

    /// Bind-only nodes have no Rust HTTP control plane: no endpoint or token
    /// is required, and HTTP-dependent operations report a clear error.
    pub fn open_local(
        state_file: PathBuf,
        node_id: String,
        client_binary: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        Self::open_inner(state_file, None, None, node_id, client_binary)
    }

    fn open_inner(
        state_file: PathBuf,
        endpoint: Option<String>,
        token_file: Option<PathBuf>,
        node_id: String,
        client_binary: PathBuf,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        use std::os::fd::AsRawFd;
        if !state_file.is_absolute() {
            return Err("state path must be absolute".into());
        }
        std::fs::create_dir_all(state_file.parent().ok_or("state parent missing")?)?;
        let state_lock = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .write(true)
            .open(state_file.with_extension("lock"))?;
        // SAFETY: live file descriptor, locking flags only. Lock stays held by Driver clones.
        if unsafe { libc::flock(state_lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err("CSI registry is already owned by another process".into());
        }
        if state_file.exists() && state_file.metadata()?.len() > 16 * 1024 * 1024 {
            return Err("registry exceeds 16 MiB limit".into());
        }
        let mut state: Registry = if state_file.exists() {
            serde_json::from_slice(&std::fs::read(&state_file)?)?
        } else {
            Registry::default()
        };
        // Normalize any legacy unnormalized mount keys/sources loaded from disk.
        let mut normalized_mounts = BTreeMap::new();
        for (key, mut rec) in state.mounts {
            let norm_key = normalize_mount_path_lexical(&key);
            if rec.kind == "publish" && rec.source.starts_with('/') {
                rec.source = normalize_mount_path_lexical(&rec.source);
            }
            normalized_mounts.insert(norm_key, rec);
        }
        state.mounts = normalized_mounts;
        // A3-29: seed the registry file at startup (fail-closed delete gate
        // must not wedge a node that has not staged anything yet).
        write_state_file(&state_file, &state)?;
        let http_enabled = endpoint.is_some();
        let endpoint = endpoint.unwrap_or_default();
        let token_file = token_file.unwrap_or_default();
        let token = if http_enabled {
            if token_file.metadata()?.len() > 8192 {
                return Err("token file exceeds limit".into());
            }
            let token = std::fs::read_to_string(&token_file)?.trim().to_owned();
            if token.is_empty() {
                return Err("empty token file".into());
            }
            token
        } else {
            String::new()
        };
        if node_id.is_empty() || node_id.len() > 256 {
            return Err("node id must be between 1 and 256 bytes".into());
        }
        // Keep idle pool timeout (10s) below dtfs-server's 15s IDLE_TIMEOUT so
        // pooled connections are retired before the server prunes them.
        let http = reqwest::Client::builder()
            .timeout(Duration::from_secs(30))
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(10))
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;
        let http_long = reqwest::Client::builder()
            .timeout(LONG_RPC_TIMEOUT)
            .connect_timeout(Duration::from_secs(5))
            .pool_idle_timeout(Duration::from_secs(10))
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;
        Ok(Self {
            state: Arc::new(Mutex::new(state)),
            state_file,
            endpoint,
            token,
            token_file,
            node_id,
            client_binary,
            http,
            http_long,
            op_locks: Arc::new(std::sync::Mutex::new(HashMap::new())),
            snapshot_refresh_ms: Arc::new(AtomicU64::new(0)),
            degraded: Arc::new(AtomicBool::new(false)),
            http_enabled,
            kernel_mount: None,
            bind_profiles: None,
            driver_name: capabilities::DRIVER_NAME.to_owned(),
            enabled_drivers: None,
            shared_mount_root: None,
            default_cache_root: PathBuf::from("/var/lib/dtfs/csi-cache"),
            clientd_binary: None,
            clientd_bind_host: "127.0.0.1".to_owned(),
            fuse_rpc_endpoint: None,
            cgroup_root: None,
            fuse_delegate_socket: None,
            _state_lock: Arc::new(state_lock),
        })
    }
    pub fn with_kernel_mount(mut self, config: KernelMount) -> Self {
        self.kernel_mount = Some(config);
        self
    }
    pub fn with_bind_profiles(mut self, profiles: BTreeMap<String, String>) -> Self {
        self.bind_profiles = Some(profiles);
        self
    }
    pub fn with_driver_name(mut self, name: impl Into<String>) -> Result<Self, Status> {
        let name = name.into();
        if name.is_empty()
            || name.len() > 63
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'))
        {
            return Err(invalid("invalid CSI driver name"));
        }
        self.driver_name = name;
        Ok(self)
    }
    pub fn with_enabled_drivers(mut self, drivers: Vec<String>) -> Result<Self, Status> {
        if drivers.is_empty() {
            return Err(invalid("DTFS_ENABLED_DRIVERS cannot be empty"));
        }
        for d in &drivers {
            if !matches!(d.as_str(), "kernel" | "fuse" | "bind") {
                return Err(invalid(&format!(
                    "unsupported driver {d:?} in DTFS_ENABLED_DRIVERS (expected kernel, fuse, or bind)"
                )));
            }
        }
        self.enabled_drivers = Some(drivers);
        Ok(self)
    }
    pub fn with_shared_mount_root(mut self, root: PathBuf) -> Result<Self, Status> {
        let raw = root.to_string_lossy();
        if canonical_absolute_path(&raw).as_deref() != Some(raw.as_ref()) {
            return Err(invalid(
                "DTFS_CSI_SHARED_MOUNT_ROOT must be a canonical absolute non-root path",
            ));
        }
        // F-P1-17: On startup, reconcile surviving shared mounts under `root` and their
        // staged bind mounts from `/proc/self/mountinfo` so restart with absent/incomplete
        // `state.json` preserves `shared_mount_id` and `staged_paths`.
        if let Ok(mountinfo) = std::fs::read_to_string("/proc/self/mountinfo") {
            if let Ok(mut state) = self.state.try_lock() {
                if reconcile_shared_mounts_from_mountinfo_text(
                    &mut state,
                    &root,
                    &self.default_cache_root,
                    &self.state_file,
                    &mountinfo,
                ) {
                    let _ = self.persist(&state);
                }
            }
        }
        self.shared_mount_root = Some(root);
        Ok(self)
    }
    pub fn with_default_cache_root(mut self, root: PathBuf) -> Result<Self, Status> {
        let raw = root.to_string_lossy();
        if canonical_absolute_path(&raw).as_deref() != Some(raw.as_ref()) {
            return Err(invalid(
                "DTFS_CSI_DEFAULT_CACHE_ROOT must be a canonical absolute non-root path",
            ));
        }
        let prev_default = self.default_cache_root.clone();
        self.default_cache_root = root;
        // F-P1-17: If `with_shared_mount_root` ran before `with_default_cache_root`,
        // update any adopted shared mounts that received the old default cache path.
        if self.shared_mount_root.is_some() && prev_default != self.default_cache_root {
            if let Ok(mut state) = self.state.try_lock() {
                let mut changed = false;
                for (mid, rec) in state.shared_mounts.iter_mut() {
                    let old_default_path = prev_default.join(mid).to_string_lossy().into_owned();
                    if rec.cache_path == old_default_path {
                        rec.cache_path = self
                            .default_cache_root
                            .join(mid)
                            .to_string_lossy()
                            .into_owned();
                        changed = true;
                    }
                }
                if changed {
                    let _ = self.persist(&state);
                }
            }
        }
        Ok(self)
    }
    pub fn with_clientd_binary(mut self, path: PathBuf) -> Self {
        self.clientd_binary = Some(path);
        self
    }
    pub fn with_clientd_bind_host(mut self, host: impl Into<String>) -> Self {
        self.clientd_bind_host = host.into();
        self
    }
    pub fn with_fuse_rpc_endpoint(mut self, endpoint: impl Into<String>) -> Self {
        self.fuse_rpc_endpoint = Some(endpoint.into());
        self
    }
    pub fn with_cgroup_root(mut self, root: PathBuf) -> Self {
        self.cgroup_root = Some(root);
        self
    }
    pub fn with_fuse_delegate_socket(mut self, socket: PathBuf) -> Self {
        self.fuse_delegate_socket = Some(socket);
        self
    }
    fn is_driver_locally_enabled(&self, driver: &str) -> bool {
        match &self.enabled_drivers {
            None => true,
            Some(list) => list.iter().any(|d| d == driver),
        }
    }
    fn is_driver_allowed(&self, driver: &str) -> bool {
        self.is_driver_locally_enabled(driver)
            || (driver == "fuse" && self.fuse_delegate_socket.is_some())
    }
    fn require_driver_enabled(&self, driver: &str) -> Result<(), Status> {
        if self.is_driver_allowed(driver) {
            Ok(())
        } else {
            let enabled = self
                .enabled_drivers
                .as_ref()
                .map(|v| v.join(","))
                .unwrap_or_else(|| "all".to_owned());
            Err(Status::failed_precondition(format!(
                "driver={driver} is not installed/enabled on this DTFS CSI instance (enabled: {enabled})"
            )))
        }
    }
    async fn fuse_delegate_client(
        &self,
    ) -> Result<node_client::NodeClient<tonic::transport::Channel>, Status> {
        let sock = self
            .fuse_delegate_socket
            .clone()
            .ok_or_else(|| Status::failed_precondition("FUSE delegate socket not configured"))?;
        let channel = tonic::transport::Endpoint::try_from("http://localhost")
            .map_err(internal)?
            .connect_timeout(Duration::from_secs(5))
            .connect_with_connector(tower::service_fn(move |_| {
                let p = sock.clone();
                tokio::net::UnixStream::connect(p)
            }))
            .await
            .map_err(|e| {
                Status::unavailable(format!("FUSE node delegate container unavailable: {e}"))
            })?;
        Ok(node_client::NodeClient::new(channel))
    }
    fn should_use_shared_mount(
        &self,
        driver: &str,
        params: &BTreeMap<String, String>,
        volume_id: &str,
    ) -> bool {
        self.shared_mount_root.is_some()
            && matches!(driver, "kernel" | "fuse")
            && csidata_id8(volume_id).is_none()
            && params.get("shared_mount").map(String::as_str) != Some("false")
    }
    async fn wait_for_clientd_healthz(&self, http_addr: &str) -> Result<(), Status> {
        let url = format!("http://{http_addr}/healthz");
        for _ in 0..150 {
            if let Ok(resp) = self.http.get(&url).timeout(Duration::from_secs(2)).send().await {
                if resp.status().is_success() {
                    return Ok(());
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        Err(Status::deadline_exceeded(format!(
            "per-mount dtfs-clientd at {http_addr} did not become healthy within 15s"
        )))
    }
    /// Ensure the node-wide shared host mountpoint for `(driver, params)` is mounted
    /// and healthy, reusing the existing superblock + daemon across all PVCs of the
    /// same StorageClass, and atomically registering `(stage_key, volume_id)` into
    /// `staged_paths` while holding `shared:{mount_id}` (`F-P0-12` TOCTOU elimination).
    async fn ensure_shared_mount(
        &self,
        driver: &str,
        params: &BTreeMap<String, String>,
        stage_key: &str,
        volume_id: &str,
    ) -> Result<shared_mount::SharedMountRecord, Status> {
        let shared_root = self
            .shared_mount_root
            .as_ref()
            .ok_or_else(|| Status::failed_precondition("DTFS_CSI_SHARED_MOUNT_ROOT not set"))?;
        let read_bps = effective_rate(params, "read")?;
        let write_bps = effective_rate(params, "write")?;
        let spec = shared_mount::SharedMountSpec::from_parameters(
            driver,
            params,
            read_bps,
            write_bps,
        )?;
        let mount_id = spec.mount_id();
        let server_root = spec.shared_server_root();
        let host_mp = shared_root.join(&mount_id);
        let host_mp_str = host_mp.to_string_lossy().into_owned();
        let cache_path = spec.resolved_cache_path(&self.default_cache_root, &mount_id);
        let cache_path_str = cache_path.to_string_lossy().into_owned();

        let shared_lock = self.op_lock(&format!("shared:{mount_id}"));
        let _guard = shared_lock.lock().await;

        // Fast path: reuse existing live & healthy shared mountpoint.
        let existing = {
            let s = self.state.lock().await;
            s.shared_mounts.get(&mount_id).cloned()
        };
        if let Some(rec) = existing {
            let entry = Self::mount_entry(&host_mp)?;
            let daemon_ok = match rec.daemon_pid {
                Some(pid) => shared_mount::is_tracked_daemon_alive(pid, &["dtfs-clientd", "dtfs"]),
                None => true,
            };
            if let Some(ent) = entry {
                if matches_driver(driver, &ent.fstype)
                    && is_mount_healthy_async(&host_mp).await
                    && daemon_ok
                {
                    let mut s = self.state.lock().await;
                    let prev_val = {
                        let shared_rec = s
                            .shared_mounts
                            .entry(mount_id.clone())
                            .or_insert_with(|| rec.clone());
                        shared_rec
                            .staged_paths
                            .insert(stage_key.to_owned(), volume_id.to_owned())
                    };
                    if let Err(err) = self.persist(&s) {
                        if let Some(shared_rec) = s.shared_mounts.get_mut(&mount_id) {
                            match prev_val {
                                Some(old) => {
                                    shared_rec.staged_paths.insert(stage_key.to_owned(), old);
                                }
                                None => {
                                    shared_rec.staged_paths.remove(stage_key);
                                }
                            }
                        }
                        return Err(err);
                    }
                    let updated = s.shared_mounts[&mount_id].clone();
                    shared_mount::write_mount_descriptor(&self.state_file, &updated);
                    return Ok(updated);
                }
            }
            // Stale or unhealthy shared mount — clean up before remounting. Live `staged_paths`
            // are refreshed from `s.shared_mounts[&mount_id]` under `self.state.lock().await`
            // upon recovery completion so concurrent state updates are never overwritten by a
            // stale pre-recovery snapshot (`F-P0-12`).
            eprintln!(
                "dtfs-csi: shared mount {mount_id} at {} is stale/unhealthy; recovering",
                host_mp.display()
            );
            let _ = force_unmount_dead_mount(&host_mp).await;
            if let Some(pid) = rec.daemon_pid {
                let _ = tokio::task::spawn_blocking(move || {
                    shared_mount::stop_tracked_daemon_pid(pid, &["dtfs-clientd", "dtfs"]);
                })
                .await;
            }
            if let Some(cg) = &rec.cgroup_path {
                let cg_path = PathBuf::from(cg);
                let _ = tokio::task::spawn_blocking(move || {
                    cgroup::cleanup_mount_cgroup(&cg_path);
                })
                .await;
            }
        } else if let Some(ent) = Self::mount_entry(&host_mp)? {
            // Orphan host mount left from a prior plugin instance with empty registry.
            if matches_driver(driver, &ent.fstype) && is_mount_healthy_async(&host_mp).await {
                let mountinfo_text = std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                let entries = parse_mountinfo_entries(&mountinfo_text);
                let desc = load_mount_descriptor(&self.state_file, &mount_id);
                let mut s = self.state.lock().await;
                let mut surviving = collect_surviving_staged_paths_for_shared(
                    &entries,
                    shared_root,
                    &ent,
                    &s.mounts,
                    desc.as_ref().map(|d| &d.staged_paths),
                );
                if let Some(ref d) = desc {
                    for (k, v) in &d.staged_paths {
                        if s.mounts.get(k).is_some_and(|m| m.kind == "stage") {
                            surviving.entry(k.clone()).or_insert_with(|| v.clone());
                        }
                    }
                }
                let mut backfilled_stage_paths: Vec<String> = Vec::new();
                for stage_p in surviving.keys() {
                    if let Some(m) = s.mounts.get_mut(stage_p) {
                        if m.kind == "stage" && m.shared_mount_id.is_none() {
                            m.shared_mount_id = Some(mount_id.clone());
                            backfilled_stage_paths.push(stage_p.clone());
                        }
                    }
                }
                surviving.insert(stage_key.to_owned(), volume_id.to_owned());
                let adopted = shared_mount::SharedMountRecord {
                    mount_id: mount_id.clone(),
                    driver: driver.to_owned(),
                    mount_key: spec.mount_key.clone(),
                    host_mountpoint: host_mp_str.clone(),
                    dev_id: ent.dev_id,
                    daemon_pid: desc.as_ref().and_then(|d| d.daemon_pid),
                    metrics_addr: desc.as_ref().and_then(|d| d.metrics_addr.clone()),
                    dtf1_addr: desc.as_ref().and_then(|d| d.dtf1_addr.clone()),
                    cache_path: cache_path_str.clone(),
                    cache_disk_bytes: spec.cache_disk_bytes,
                    cache_memory_bytes: spec.cache_memory_bytes,
                    ram_read_bytes: spec.ram_read_bytes,
                    ram_write_bytes: spec.ram_write_bytes,
                    read_bps: spec.read_bps,
                    write_bps: spec.write_bps,
                    cpu_limit_milli: spec.cpu_limit_milli,
                    cgroup_path: desc.as_ref().and_then(|d| d.cgroup_path.clone()),
                    max_conn_pool: spec.max_conn_pool,
                    exclusive: spec.exclusive,
                    server_root: server_root.clone(),
                    staged_paths: surviving,
                };
                s.shared_mounts.insert(mount_id.clone(), adopted.clone());
                if let Err(err) = self.persist(&s) {
                    s.shared_mounts.remove(&mount_id);
                    for stage_p in backfilled_stage_paths {
                        if let Some(m) = s.mounts.get_mut(&stage_p) {
                            if m.shared_mount_id.as_deref() == Some(mount_id.as_str()) {
                                m.shared_mount_id = None;
                            }
                        }
                    }
                    return Err(err);
                }
                shared_mount::write_mount_descriptor(&self.state_file, &adopted);
                return Ok(adopted);
            } else {
                let _ = force_unmount_dead_mount(&host_mp).await;
            }
        }

        // Ensure `/volumes` (and any SC-scoped exclusive root) exists on the DTFS authority server.
        self.ensure_dir("/volumes").await?;
        if server_root != "/volumes" {
            self.ensure_dir(&server_root).await?;
        }
        std::fs::create_dir_all(&host_mp).map_err(internal)?;
        std::fs::create_dir_all(&cache_path).map_err(internal)?;

        let mut daemon_pid: Option<u32> = None;
        let mut metrics_addr: Option<String> = None;
        let mut dtf1_addr: Option<String> = None;
        let mut cgroup_path: Option<String> = None;
        let mut child_guard: Option<ChildGuard> = None;

        let apply_cgroup_for_pid = |pid: u32| -> Result<Option<String>, Status> {
            let Some(milli) = spec.cpu_limit_milli else {
                return Ok(None);
            };
            let root = cgroup::resolve_cgroup_root(self.cgroup_root.as_deref()).ok_or_else(|| {
                Status::failed_precondition(
                    "cpu_limit requested but no cgroup v2 hierarchy found (mount /sys/fs/cgroup at /host/sys/fs/cgroup)",
                )
            })?;
            let leaf = cgroup::apply_cpu_limit(&root, &mount_id, milli, pid).map_err(|e| {
                Status::internal(format!("failed to apply cpu_limit={milli}m for {mount_id}: {e}"))
            })?;
            Ok(Some(leaf.to_string_lossy().into_owned()))
        };

        if driver == "kernel" {
            let kcfg = self.verify_kernel_node().await?;
            let mut effective_data_server: Option<String> =
                kcfg.data_server.map(|s| s.to_string());
            let mut pass_rates_to_kernel = true;

            if let Some(clientd_bin) = &self.clientd_binary {
                let dtf1_port = shared_mount::allocate_free_tcp_port(&self.clientd_bind_host)
                    .map_err(internal)?;
                let mut http_port = shared_mount::allocate_free_tcp_port(&self.clientd_bind_host)
                    .map_err(internal)?;
                if http_port == dtf1_port {
                    http_port = shared_mount::allocate_free_tcp_port(&self.clientd_bind_host)
                        .map_err(internal)?;
                }
                let listen_dtf1 = format!("{}:{dtf1_port}", self.clientd_bind_host);
                let listen_http = format!("{}:{http_port}", self.clientd_bind_host);
                let desc_dir = shared_mount::mount_descriptors_dir(&self.state_file);
                std::fs::create_dir_all(&desc_dir).map_err(internal)?;
                let cfg_path = desc_dir.join(format!("{mount_id}.clientd.json"));
                let mut cfg_json = json!({
                    "listen_dtf1": listen_dtf1,
                    "listen_http": listen_http,
                    "server_http": self.endpoint,
                    "token_file": self.token_file.to_string_lossy(),
                    "cache_dir": cache_path_str,
                    "ram_read_bytes": spec.ram_read_bytes,
                    "ram_write_bytes": spec.ram_write_bytes,
                    "disk_cache_bytes": spec.cache_disk_bytes,
                    "bos_max_concurrency": spec.max_conn_pool,
                    "bos_pool_idle_per_host": spec.max_conn_pool,
                });
                if let Some(r) = spec.read_bps {
                    cfg_json["read_bps"] = json!(r);
                }
                if let Some(w) = spec.write_bps {
                    cfg_json["write_bps"] = json!(w);
                }
                apply_shared_spec_to_clientd_json(&mut cfg_json, &spec);
                std::fs::write(
                    &cfg_path,
                    serde_json::to_vec_pretty(&cfg_json).map_err(internal)?,
                )
                .map_err(internal)?;

                let mut clientd_cmd = Command::new(clientd_bin);
                clientd_cmd
                    .arg(&cfg_path)
                    .stdin(std::process::Stdio::null())
                    .stdout(std::process::Stdio::null())
                    .stderr(std::process::Stdio::inherit());
                if let Some(milli) = spec.cpu_limit_milli {
                    clientd_cmd.env(
                        "TOKIO_WORKER_THREADS",
                        cgroup::recommended_worker_threads(milli).to_string(),
                    );
                }
                let child = ChildGuard::new(
                    clientd_cmd.spawn().map_err(internal)?,
                    self.degraded.clone(),
                    format!("dtfs-clientd rollback for {mount_id}"),
                );
                let pid = match child.id() {
                    Some(pid) => pid,
                    None => {
                        child.kill_and_reap().await;
                        return Err(internal("dtfs-clientd exited immediately"));
                    }
                };
                if let Err(err) = apply_cgroup_for_pid(pid).map(|cg| cgroup_path = cg) {
                    child.kill_and_reap().await;
                    return Err(err);
                }
                if let Err(err) = self.wait_for_clientd_healthz(&listen_http).await {
                    child.kill_and_reap().await;
                    if let Some(cg) = &cgroup_path {
                        cgroup::cleanup_mount_cgroup(Path::new(cg));
                    }
                    return Err(err);
                }
                daemon_pid = Some(pid);
                dtf1_addr = Some(listen_dtf1.clone());
                metrics_addr = Some(listen_http);
                effective_data_server = Some(listen_dtf1);
                child_guard = Some(child);
                // Rate limits are enforced on BOS network IO in per-mount dtfs-clientd
                // so local cache hits remain full speed while network IO is strictly paced.
                pass_rates_to_kernel = false;
            }

            let effective_local_meta = spec.local_meta.unwrap_or(spec.exclusive);
            let mut cmd = Command::new(&self.client_binary);
            cmd.arg("mount")
                .arg(&host_mp)
                .arg("--root")
                .arg(&server_root)
                .arg("--driver")
                .arg("kernel")
                .arg("--endpoint")
                .arg(&self.endpoint)
                .arg("--token-file")
                .arg(&self.token_file)
                .arg("--kernel-server")
                .arg(kcfg.server.to_string())
                .arg("--cache-bytes")
                .arg(spec.kernel_cache_bytes().to_string())
                .arg("--rpc-slots")
                .arg(spec.kernel_rpc_slots().to_string())
                .arg("--exclusive")
                .arg(if spec.exclusive { "true" } else { "false" })
                .arg("--local-meta")
                .arg(if effective_local_meta { "true" } else { "false" })
                .arg("--fsync")
                .arg(spec.fsync.as_deref().unwrap_or("memory"))
                .arg("--statfs-usage")
                .arg("path");
            if let Some(ds) = &effective_data_server {
                cmd.arg("--kernel-data-server").arg(ds);
            }
            if pass_rates_to_kernel {
                if let Some(r) = spec.read_bps {
                    cmd.arg("--read-bps").arg(r.to_string());
                }
                if let Some(w) = spec.write_bps {
                    cmd.arg("--write-bps").arg(w.to_string());
                }
            }
            append_shared_spec_hard_limit_args(&mut cmd, &spec);
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit());
            if let Err(err) = Self::command(&mut cmd).await {
                if let Some(guard) = child_guard.take() {
                    guard.kill_and_reap().await;
                }
                if let Some(cg) = &cgroup_path {
                    cgroup::cleanup_mount_cgroup(Path::new(cg));
                }
                return Err(err);
            }
        } else {
            // FUSE v2 shared host mountpoint (single daemon for all PVCs of this SC).
            let http_port =
                shared_mount::allocate_free_tcp_port("127.0.0.1").map_err(internal)?;
            let listen_http = format!("127.0.0.1:{http_port}");
            let mut cmd = Command::new(&self.client_binary);
            cmd.arg("mount")
                .arg(&host_mp)
                .arg("--root")
                .arg("/volumes")
                .arg("--driver")
                .arg("fuse")
                .arg("--endpoint")
                .arg(&self.endpoint)
                .arg("--token-file")
                .arg(&self.token_file)
                .arg("--fuse-engine")
                .arg("v2")
                .arg("--data-plane")
                .arg("embedded")
                .arg("--cache-dir")
                .arg(&cache_path_str)
                .arg("--disk-cache-bytes")
                .arg(spec.cache_disk_bytes.to_string())
                .arg("--ram-read-bytes")
                .arg(spec.ram_read_bytes.to_string())
                .arg("--ram-write-bytes")
                .arg(spec.ram_write_bytes.to_string())
                .arg("--bos-max-concurrency")
                .arg(spec.max_conn_pool.to_string())
                .arg("--bos-pool-idle-per-host")
                .arg(spec.max_conn_pool.to_string())
                .arg("--rpc-connections")
                .arg(spec.fuse_rpc_connections().to_string())
                .arg("--allow-other")
                .arg(if spec.allow_other { "true" } else { "false" })
                .arg("--allow-weakened-fsync")
                .arg(if spec.allow_weakened_fsync {
                    "true"
                } else {
                    "false"
                })
                .arg("--metrics-listen")
                .arg(&listen_http);
            if let Some(rpc_ep) = spec
                .rpc_endpoint
                .as_deref()
                .or(self.fuse_rpc_endpoint.as_deref())
            {
                cmd.arg("--rpc-endpoint").arg(rpc_ep);
            }
            if let Some(r) = spec.read_bps {
                cmd.arg("--read-bps").arg(r.to_string());
            }
            if let Some(w) = spec.write_bps {
                cmd.arg("--write-bps").arg(w.to_string());
            }
            if let Some(workers) = spec.fuse_workers.or_else(|| {
                spec.cpu_limit_milli
                    .map(|m| cgroup::recommended_worker_threads(m) as u64)
            }) {
                cmd.arg("--fuse-workers").arg(workers.clamp(1, 32).to_string());
            }
            if let Some(v) = &spec.coherence_endpoint {
                cmd.arg("--coherence-endpoint").arg(v);
            }
            if let Some(v) = &spec.fuse_passthrough {
                cmd.arg("--fuse-passthrough").arg(v);
            }
            if let Some(v) = &spec.fuse_io_uring {
                cmd.arg("--fuse-io-uring").arg(v);
            }
            if let Some(v) = &spec.fuse_splice {
                cmd.arg("--fuse-splice").arg(v);
            }
            append_shared_spec_hard_limit_args(&mut cmd, &spec);
            if let Some(milli) = spec.cpu_limit_milli {
                cmd.env(
                    "TOKIO_WORKER_THREADS",
                    cgroup::recommended_worker_threads(milli).to_string(),
                );
            }
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit());

            let mut child = ChildGuard::new(
                cmd.spawn().map_err(internal)?,
                self.degraded.clone(),
                format!("DTFS shared FUSE daemon rollback for {mount_id}"),
            );
            let pid = match child.id() {
                Some(pid) => pid,
                None => {
                    child.kill_and_reap().await;
                    return Err(internal("DTFS FUSE daemon exited immediately"));
                }
            };
            if let Err(err) = apply_cgroup_for_pid(pid).map(|cg| cgroup_path = cg) {
                child.kill_and_reap().await;
                return Err(err);
            }
            let mut mounted = false;
            for _ in 0..150 {
                match child.try_wait() {
                    Ok(Some(status)) => {
                        child.mark_exited();
                        if let Some(cg) = &cgroup_path {
                            cgroup::cleanup_mount_cgroup(Path::new(cg));
                        }
                        return Err(internal(format!(
                            "DTFS shared FUSE mount exited {status}"
                        )));
                    }
                    Ok(None) => {}
                    Err(err) => {
                        child.kill_and_reap().await;
                        let _ = force_unmount_dead_mount(&host_mp).await;
                        if let Some(cg) = &cgroup_path {
                            cgroup::cleanup_mount_cgroup(Path::new(cg));
                        }
                        return Err(internal(err));
                    }
                }
                let mount_fs = match Self::mount_info(&host_mp) {
                    Ok(fs) => fs,
                    Err(err) => {
                        child.kill_and_reap().await;
                        let _ = force_unmount_dead_mount(&host_mp).await;
                        if let Some(cg) = &cgroup_path {
                            cgroup::cleanup_mount_cgroup(Path::new(cg));
                        }
                        return Err(err);
                    }
                };
                if mount_fs
                    .as_deref()
                    .map(|fs| matches_driver("fuse", fs))
                    .unwrap_or(false)
                    && is_mount_healthy_async(&host_mp).await
                {
                    mounted = true;
                    break;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
            if !mounted {
                child.kill_and_reap().await;
                let _ = force_unmount_dead_mount(&host_mp).await;
                if let Some(cg) = &cgroup_path {
                    cgroup::cleanup_mount_cgroup(Path::new(cg));
                }
                return Err(Status::deadline_exceeded(
                    "DTFS shared FUSE mount did not appear healthy in mountinfo",
                ));
            }
            daemon_pid = Some(pid);
            metrics_addr = Some(listen_http);
            child_guard = Some(child);
        }

        let entry = match Self::mount_entry(&host_mp) {
            Ok(Some(e)) if matches_driver(driver, &e.fstype) => e,
            Ok(_) => {
                if let Some(guard) = child_guard.take() {
                    guard.kill_and_reap().await;
                }
                let _ = force_unmount_dead_mount(&host_mp).await;
                if let Some(cg) = &cgroup_path {
                    cgroup::cleanup_mount_cgroup(Path::new(cg));
                }
                return Err(Status::failed_precondition(format!(
                    "shared {driver} mount did not produce expected mountinfo entry at {}",
                    host_mp.display()
                )));
            }
            Err(err) => {
                if let Some(guard) = child_guard.take() {
                    guard.kill_and_reap().await;
                }
                let _ = force_unmount_dead_mount(&host_mp).await;
                if let Some(cg) = &cgroup_path {
                    cgroup::cleanup_mount_cgroup(Path::new(cg));
                }
                return Err(err);
            }
        };

        let mut rec = shared_mount::SharedMountRecord {
            mount_id: mount_id.clone(),
            driver: driver.to_owned(),
            mount_key: spec.mount_key,
            host_mountpoint: host_mp_str,
            dev_id: entry.dev_id,
            daemon_pid,
            metrics_addr,
            dtf1_addr,
            cache_path: cache_path_str,
            cache_disk_bytes: spec.cache_disk_bytes,
            cache_memory_bytes: spec.cache_memory_bytes,
            ram_read_bytes: spec.ram_read_bytes,
            ram_write_bytes: spec.ram_write_bytes,
            read_bps: spec.read_bps,
            write_bps: spec.write_bps,
            cpu_limit_milli: spec.cpu_limit_milli,
            cgroup_path: cgroup_path.clone(),
            max_conn_pool: spec.max_conn_pool,
            exclusive: spec.exclusive,
            server_root,
            staged_paths: BTreeMap::new(),
        };
        {
            // F-P0-12: Refresh live `staged_paths` from `s.shared_mounts` under `self.state`
            // (while holding `shared:{mount_id}`) before inserting `stage_key`, so recovery
            // preserves surviving reservations without overwriting with a stale snapshot.
            let mut s = self.state.lock().await;
            let mut live_staged_paths = s
                .shared_mounts
                .get(&mount_id)
                .map(|r| r.staged_paths.clone())
                .unwrap_or_default();
            live_staged_paths.insert(stage_key.to_owned(), volume_id.to_owned());
            rec.staged_paths = live_staged_paths;
            let prev = s.shared_mounts.insert(mount_id.clone(), rec.clone());
            if let Err(err) = self.persist(&s) {
                match prev {
                    Some(old) => {
                        s.shared_mounts.insert(mount_id.clone(), old);
                    }
                    None => {
                        s.shared_mounts.remove(&mount_id);
                    }
                }
                drop(s);
                if let Some(guard) = child_guard.take() {
                    guard.kill_and_reap().await;
                }
                let _ = force_unmount_dead_mount(&host_mp).await;
                if let Some(cg) = &cgroup_path {
                    cgroup::cleanup_mount_cgroup(Path::new(cg));
                }
                return Err(err);
            }
        }
        shared_mount::write_mount_descriptor(&self.state_file, &rec);

        if let Some(mut child) = child_guard.take().and_then(ChildGuard::disarm) {
            let label = mount_id.clone();
            tokio::spawn(async move {
                match child.wait().await {
                    Ok(status) => {
                        eprintln!("dtfs-csi: shared mount daemon {label} exited ({status})");
                    }
                    Err(err) => {
                        eprintln!("dtfs-csi: failed waiting on shared mount daemon {label}: {err}");
                    }
                }
            });
        }
        Ok(rec)
    }

    /// Release an in-progress `staged_paths` reservation for `stage_key` on `mount_id`
    /// and tear down the shared host mount if no other staged PVCs remain — all under
    /// a single `shared:{mount_id}` lock (`F-P0-12`, lock order `path:* -> shared:* -> state`).
    async fn release_shared_stage_reservation(&self, mount_id: &str, stage_key: &str) {
        let shared_lock = self.op_lock(&format!("shared:{mount_id}"));
        let _guard = shared_lock.lock().await;
        {
            let mut s = self.state.lock().await;
            if let Some(shared_rec) = s.shared_mounts.get_mut(mount_id) {
                if shared_rec.staged_paths.remove(stage_key).is_some() {
                    shared_mount::write_mount_descriptor(&self.state_file, shared_rec);
                    let _ = self.persist(&s);
                }
            }
        }
        self.maybe_teardown_shared_mount_locked(mount_id).await;
    }

    /// Tear down a shared host mountpoint once its last staged PVC unstages.
    /// Caller MUST already hold `op_lock("shared:{mount_id}")`.
    async fn maybe_teardown_shared_mount_locked(&self, mount_id: &str) {
        let rec = {
            let s = self.state.lock().await;
            match s.shared_mounts.get(mount_id) {
                Some(r) if r.staged_paths.is_empty() => r.clone(),
                _ => return,
            }
        };
        let host_mp = PathBuf::from(&rec.host_mountpoint);
        if let Ok(Some(fs)) = Self::mount_info(&host_mp) {
            if is_dtfs(&fs) {
                let _ = self.unmount_staged_path(&host_mp, &fs, false).await;
            }
        }
        if let Some(pid) = rec.daemon_pid {
            let pid_copy = pid;
            let _ = tokio::task::spawn_blocking(move || {
                shared_mount::stop_tracked_daemon_pid(pid_copy, &["dtfs-clientd", "dtfs"]);
            })
            .await;
        }
        if let Some(cg) = &rec.cgroup_path {
            let cg_path = PathBuf::from(cg);
            let _ = tokio::task::spawn_blocking(move || {
                cgroup::cleanup_mount_cgroup(&cg_path);
            })
            .await;
        }
        let mut s = self.state.lock().await;
        if s.shared_mounts
            .get(mount_id)
            .is_some_and(|r| r.staged_paths.is_empty())
        {
            s.shared_mounts.remove(mount_id);
            let _ = self.persist(&s);
            shared_mount::remove_mount_descriptor(&self.state_file, mount_id);
        }
    }
    async fn verify_kernel_node(&self) -> Result<&KernelMount, Status> {
        let config = self.kernel_mount.as_ref().ok_or_else(|| Status::failed_precondition("native mounts require administrator DTFS_KERNEL_SERVER and DTFS_KERNEL_GUARD_BINARY"))?;
        config.verify(&self.node_id, self.degraded.clone()).await?;
        Ok(config)
    }
    /// H5 fast-fail gate for mount-path RPCs.
    fn reject_if_degraded(&self) -> Result<(), Status> {
        if self.degraded.load(Ordering::SeqCst) {
            return Err(Status::unavailable(
                "DTFS CSI node is degraded: a mount helper ignored SIGKILL and awaits manual recovery; restart the daemonset",
            ));
        }
        Ok(())
    }
    /// H6: keyed async lock. Same-key operations serialize; everything else
    /// proceeds independently. The map is pruned once it grows.
    fn op_lock(&self, key: &str) -> Arc<Mutex<()>> {
        let mut map = self
            .op_locks
            .lock()
            .unwrap_or_else(|poison| poison.into_inner());
        if map.len() > 4096 {
            map.retain(|_, lock| Arc::strong_count(lock) > 1);
        }
        map.entry(key.to_owned())
            .or_insert_with(|| Arc::new(Mutex::new(())))
            .clone()
    }
    /// Acquire two per-path async locks in deterministic sorted order,
    /// deduplicating when both paths are equal to prevent self-deadlock and
    /// ABBA deadlocks between concurrent NodePublish / NodeUnstage RPCs.
    async fn acquire_two_path_locks(
        &self,
        a: &str,
        b: &str,
    ) -> (
        tokio::sync::OwnedMutexGuard<()>,
        Option<tokio::sync::OwnedMutexGuard<()>>,
    ) {
        let key_a = format!("path:{a}");
        let key_b = format!("path:{b}");
        if key_a == key_b {
            (self.op_lock(&key_a).lock_owned().await, None)
        } else if key_a < key_b {
            let g1 = self.op_lock(&key_a).lock_owned().await;
            let g2 = self.op_lock(&key_b).lock_owned().await;
            (g1, Some(g2))
        } else {
            let g1 = self.op_lock(&key_b).lock_owned().await;
            let g2 = self.op_lock(&key_a).lock_owned().await;
            (g1, Some(g2))
        }
    }
    /// True if `normalized_path` is a protected administrator-owned bind host
    /// mount/base path that restart-adoption must never unmount.
    fn is_protected_bind_base(&self, normalized_path: &str) -> bool {
        let check_base = |raw: &str| -> bool {
            let base = normalize_mount_path_lexical(raw);
            if normalized_path == base {
                return true;
            }
            // Also protect the parent DTFS mount carrying `<mount>/.csidata`.
            if let Some(parent) = Path::new(&base).parent() {
                let p = normalize_mount_path_lexical(&parent.to_string_lossy());
                if p != "/" && normalized_path == p {
                    return true;
                }
            }
            false
        };
        if check_base(DEFAULT_BIND_BASE) {
            return true;
        }
        if let Ok(env_base) = std::env::var("DTFS_CSI_HOST_BASE") {
            if !env_base.is_empty() && check_base(&env_base) {
                return true;
            }
        }
        if let Some(profiles) = &self.bind_profiles {
            if profiles.values().any(|base| check_base(base)) {
                return true;
            }
        } else if let Ok(raw) = std::env::var("DTFS_CSI_BIND_PROFILES") {
            if let Ok(profiles) = parse_bind_profiles(&raw) {
                if profiles.values().any(|base| check_base(base)) {
                    return true;
                }
            }
        }
        false
    }
    /// H6: refresh pending snapshot states at most once per two seconds.
    fn snapshot_refresh_due(&self) -> bool {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let last = self.snapshot_refresh_ms.load(Ordering::Relaxed);
        if now.saturating_sub(last) < 2000 {
            return false;
        }
        self.snapshot_refresh_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
    }
    fn bind_plan(
        &self,
        volume_id: &str,
        subdir: &str,
        params: &BTreeMap<String, String>,
    ) -> Result<BindPlan, Status> {
        let env_base = std::env::var("DTFS_CSI_HOST_BASE").ok();
        let env_profiles;
        let profiles = match &self.bind_profiles {
            Some(configured) => configured,
            None => {
                env_profiles = match std::env::var("DTFS_CSI_BIND_PROFILES")
                    .ok()
                    .filter(|value| !value.is_empty())
                {
                    Some(raw) => parse_bind_profiles(&raw)?,
                    None => BTreeMap::new(),
                };
                &env_profiles
            }
        };
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(internal)?;
        bind_plan_from(
            volume_id,
            subdir,
            params,
            env_base.as_deref(),
            profiles,
            &mountinfo,
        )
    }
    fn persist(&self, s: &Registry) -> Result<(), Status> {
        write_state_file(&self.state_file, s)
    }
    async fn rpc(&self, op: &str, args: Value) -> Result<Value, Status> {
        self.rpc_with(&self.http, op, args).await
    }
    /// H7: long-deadline variant for durable snapshot/clone/fsync/remove.
    async fn rpc_long(&self, op: &str, args: Value) -> Result<Value, Status> {
        self.rpc_with(&self.http_long, op, args).await
    }
    async fn rpc_with(
        &self,
        client: &reqwest::Client,
        op: &str,
        args: Value,
    ) -> Result<Value, Status> {
        if !self.http_enabled {
            return Err(Status::failed_precondition(
                "DTFS HTTP control plane is not configured (DTFS_ENDPOINT/DTFS_TOKEN_FILE missing); bind-only nodes cannot use this operation",
            ));
        }
        let url = format!("{}/api/v1/rpc", self.endpoint.trim_end_matches('/'));
        let payload = json!({"op": op, "args": args});
        let max_attempts = if is_idempotent_csi_rpc(op) { 2 } else { 1 };
        let mut parsed_value: Option<Value> = None;
        for attempt in 0..max_attempts {
            let response = match client
                .post(&url)
                .bearer_auth(&self.token)
                .json(&payload)
                .send()
                .await
            {
                Ok(resp) => resp,
                Err(e) if attempt + 1 < max_attempts && is_stale_keepalive_error(&e) => {
                    eprintln!(
                        "dtfs-csi: retrying idempotent RPC {op} once after stale connection error: {e}"
                    );
                    continue;
                }
                Err(e) => return Err(map_rpc_send_error(e)),
            };
            if response.status().as_u16() == 401 {
                return Err(Status::unauthenticated("DTFS session rejected"));
            }
            match response.json::<Value>().await {
                Ok(v) => {
                    parsed_value = Some(v);
                    break;
                }
                Err(e) if attempt + 1 < max_attempts && is_stale_keepalive_error(&e) => {
                    eprintln!(
                        "dtfs-csi: retrying idempotent RPC {op} once after stale response read error: {e}"
                    );
                    continue;
                }
                Err(e) => {
                    if e.is_timeout() {
                        return Err(Status::deadline_exceeded(
                            "DTFS backend operation deadline exceeded",
                        ));
                    } else {
                        return Err(internal("invalid backend response"));
                    }
                }
            }
        }
        let value = parsed_value.ok_or_else(|| Status::unavailable("DTFS endpoint error"))?;
        if value["ok"] == true {
            return Ok(value["result"].clone());
        }
        let message = value["error"]["message"]
            .as_str()
            .unwrap_or("backend operation failed");
        Err(match value["error"]["code"].as_i64().unwrap_or(5) {
            2 => Status::not_found(message),
            13 | 1 => Status::permission_denied(message),
            17 => Status::already_exists(message),
            28 | 122 | 12 => Status::resource_exhausted(message),
            11 => Status::unavailable(message),
            116 => Status::aborted(message),
            22 => Status::invalid_argument(message),
            _ => Status::internal(message),
        })
    }
    async fn ensure_dir_mode(&self, path: &str, mode: u64) -> Result<(), Status> {
        match self
            .rpc("mkdir", json!({"path":path,"mode":mode,"uid":0,"gid":0}))
            .await
        {
            Ok(_) => Ok(()),
            Err(e) if e.code() == tonic::Code::AlreadyExists => Ok(()),
            Err(e) => Err(e),
        }
    }
    async fn ensure_dir(&self, path: &str) -> Result<(), Status> {
        self.ensure_dir_mode(path, 0o755).await
    }
    /// `.csidata` directories are root-owned 0700. An existing entry is only
    /// accepted when it already is a root-owned 0700 directory: a replay is
    /// fine, a squatted path or wrong mode is refused (prd/csidata-pv-design).
    async fn ensure_private_dir(&self, path: &str) -> Result<(), Status> {
        self.ensure_dir_mode(path, 0o700).await?;
        let stat = self.rpc("stat", json!({"path":path})).await?;
        // Server Stat `kind` serializes lowercase ("dir").
        let directory = stat["kind"].as_str() == Some("dir");
        let mode = stat["mode"].as_u64().unwrap_or(0) & 0o777;
        let owner = stat["uid"].as_u64() == Some(0) && stat["gid"].as_u64() == Some(0);
        if !directory || mode != 0o700 || !owner {
            return Err(Status::failed_precondition(format!(
                "reserved directory {path} must be a root-owned 0700 directory"
            )));
        }
        Ok(())
    }
    fn mount_path(p: &str) -> Result<PathBuf, Status> {
        let normalized = canonical_absolute_path(p).ok_or_else(|| {
            invalid("mount path must be an absolute non-root path without traversal")
        })?;
        Ok(PathBuf::from(normalized))
    }
    fn mount_entry(path: &Path) -> Result<Option<MountEntry>, Status> {
        let text = std::fs::read_to_string("/proc/self/mountinfo").map_err(internal)?;
        mount_entry_from_text(&text, path)
    }
    fn mount_info(path: &Path) -> Result<Option<String>, Status> {
        let text = std::fs::read_to_string("/proc/self/mountinfo").map_err(internal)?;
        mount_info_from_text(&text, path)
    }
    async fn unmount_staged_path(
        &self,
        path: &Path,
        fs: &str,
        is_bind: bool,
    ) -> Result<(), Status> {
        if is_mount_dead_async(path).await {
            eprintln!(
                "dtfs-csi: detected dead {fs} staging mount at {}; lazy-unmounting",
                path.display()
            );
            return force_unmount_dead_mount(path).await;
        }
        let res = if is_bind {
            run_bind_unmount(&SystemExec, path).await
        } else {
            Self::command(Command::new(&self.client_binary).arg("unmount").arg(path)).await
        };
        match res {
            Ok(()) => Ok(()),
            Err(err) => {
                if is_mount_dead_async(path).await {
                    eprintln!(
                        "dtfs-csi: staging mount {} entered dead state during unmount ({err}); lazy-unmounting",
                        path.display()
                    );
                    force_unmount_dead_mount(path).await
                } else if Self::mount_info(path)?.is_none() {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }
    async fn unmount_published_path(path: &Path) -> Result<(), Status> {
        if is_mount_dead_async(path).await {
            eprintln!(
                "dtfs-csi: detected dead publish mount at {}; lazy-unmounting",
                path.display()
            );
            return force_unmount_dead_mount(path).await;
        }
        match Self::command(Command::new("umount").arg(path)).await {
            Ok(()) => Ok(()),
            Err(err) => {
                if is_mount_dead_async(path).await {
                    eprintln!(
                        "dtfs-csi: publish mount {} entered dead state during unmount ({err}); lazy-unmounting",
                        path.display()
                    );
                    force_unmount_dead_mount(path).await
                } else if Self::mount_info(path)?.is_none() {
                    Ok(())
                } else {
                    Err(err)
                }
            }
        }
    }
    async fn command(c: &mut Command) -> Result<(), Status> {
        c.kill_on_drop(true);
        let status = tokio::time::timeout(Duration::from_secs(30), c.status())
            .await
            .map_err(|_| Status::deadline_exceeded("mount operation deadline exceeded"))?
            .map_err(internal)?;
        if status.success() {
            Ok(())
        } else {
            Err(internal(format!("mount operation exited {status}")))
        }
    }
}
fn is_idempotent_csi_rpc(op: &str) -> bool {
    matches!(
        op,
        "status" | "stat" | "capacity" | "snapshots" | "snapshot_status" | "quota_get"
    )
}
fn is_stale_keepalive_error(err: &reqwest::Error) -> bool {
    if err.is_timeout() || err.is_connect() {
        return false;
    }
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(io) = e.downcast_ref::<std::io::Error>() {
            if matches!(
                io.kind(),
                std::io::ErrorKind::ConnectionReset
                    | std::io::ErrorKind::BrokenPipe
                    | std::io::ErrorKind::UnexpectedEof
                    | std::io::ErrorKind::ConnectionAborted
            ) {
                return true;
            }
        }
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("connection closed before message completed")
            || msg.contains("connection reset")
            || msg.contains("broken pipe")
            || msg.contains("unexpected eof")
            || msg.contains("incomplete message")
            || msg.contains("channel closed")
        {
            return true;
        }
        cur = e.source();
    }
    false
}
/// Lexically normalize an absolute or relative path by collapsing `//` and `.`
/// and stripping trailing `/` (except for root `/`). Never calls `stat()`.
fn normalize_mount_path_lexical(raw: &str) -> String {
    if raw.is_empty() {
        return String::new();
    }
    let absolute = raw.starts_with('/');
    let mut parts = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        parts.push(part);
    }
    if absolute {
        if parts.is_empty() {
            "/".to_owned()
        } else {
            format!("/{}", parts.join("/"))
        }
    } else if parts.is_empty() {
        ".".to_owned()
    } else {
        parts.join("/")
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
struct MountEntry {
    dev_id: String,
    fs_root: String,
    mount_point: String,
    readonly: bool,
    fstype: String,
}
/// Parse `/proc/self/mountinfo` and return the **LAST** (topmost) matching
/// mount entry for `path` (normalized lexically so `//`, `.`, and trailing `/`
/// match mountinfo consistently and stacked mounts resolve to the top layer).
fn mount_entry_from_text(text: &str, path: &Path) -> Result<Option<MountEntry>, Status> {
    let target = normalize_mount_path_lexical(&path.to_string_lossy());
    let mut matched: Option<MountEntry> = None;
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() <= 6 {
            continue;
        }
        let mount_point = normalize_mount_path_lexical(&decode_mount(fields[4]));
        if mount_point == target {
            let sep = fields[6..]
                .iter()
                .position(|x| *x == "-")
                .map(|i| 6 + i)
                .ok_or_else(|| internal("invalid mountinfo"))?;
            let Some(fstype) = fields.get(sep + 1) else {
                continue;
            };
            let readonly = fields[5].split(',').any(|opt| opt == "ro");
            matched = Some(MountEntry {
                dev_id: fields[2].to_owned(),
                fs_root: decode_mount(fields[3]),
                mount_point,
                readonly,
                fstype: (*fstype).to_owned(),
            });
        }
    }
    Ok(matched)
}
fn mount_info_from_text(text: &str, path: &Path) -> Result<Option<String>, Status> {
    Ok(mount_entry_from_text(text, path)?.map(|entry| entry.fstype))
}

/// Parse all topmost mount entries from `/proc/self/mountinfo` text (last entry per
/// normalized mountpoint wins for stacked mounts).
fn parse_mountinfo_entries(text: &str) -> Vec<MountEntry> {
    let mut by_mp: BTreeMap<String, MountEntry> = BTreeMap::new();
    for line in text.lines() {
        let fields: Vec<_> = line.split_whitespace().collect();
        if fields.len() <= 6 {
            continue;
        }
        let Some(sep) = fields[6..].iter().position(|x| *x == "-").map(|i| 6 + i) else {
            continue;
        };
        let Some(fstype) = fields.get(sep + 1) else {
            continue;
        };
        let mount_point = normalize_mount_path_lexical(&decode_mount(fields[4]));
        let readonly = fields[5].split(',').any(|opt| opt == "ro");
        by_mp.insert(
            mount_point.clone(),
            MountEntry {
                dev_id: fields[2].to_owned(),
                fs_root: decode_mount(fields[3]),
                mount_point,
                readonly,
                fstype: (*fstype).to_owned(),
            },
        );
    }
    by_mp.into_values().collect()
}

/// Extract the child volume directory name if `candidate_fs_root` is a direct child
/// of `shared_fs_root` (e.g. `/` + `/vol-abc` -> `Some("vol-abc")`, or
/// `/volumes/sc-a` + `/volumes/sc-a/vol-abc` -> `Some("vol-abc")`).
fn child_volume_under_shared_fs_root(
    shared_fs_root: &str,
    candidate_fs_root: &str,
) -> Option<String> {
    let base = normalize_mount_path_lexical(shared_fs_root);
    let cand = normalize_mount_path_lexical(candidate_fs_root);
    let rel = if base == "/" {
        cand.strip_prefix('/')?
    } else {
        cand.strip_prefix(&base)?.strip_prefix('/')?
    };
    if rel.is_empty() || rel.contains('/') {
        return None;
    }
    Some(rel.to_owned())
}

/// Identify standard kubelet pod publish paths using the exact consecutive component
/// pattern `pods/<uid>/volumes` or `pods/<uid>/volume-subpaths` so arbitrary ancestor
/// directories named `pods` never misclassify staging paths (`F-P1-17`).
fn is_kubelet_publish_path(mount_point: &str) -> bool {
    let normals: Vec<&std::ffi::OsStr> = Path::new(mount_point)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    normals.windows(3).any(|w| {
        w[0] == "pods"
            && !w[1].is_empty()
            && (w[2] == "volumes" || w[2] == "volume-subpaths")
    })
}

/// Identify standard kubelet CSI staging paths (`.../plugins/kubernetes.io/csi/...` or
/// ending in `globalmount`) so unrelated bind mounts outside kubelet's staging tree are
/// never adopted into `staged_paths` where `NodeUnstageVolume` would never remove them.
fn is_kubelet_staging_path(mount_point: &str) -> bool {
    let normals: Vec<&std::ffi::OsStr> = Path::new(mount_point)
        .components()
        .filter_map(|c| match c {
            std::path::Component::Normal(n) => Some(n),
            _ => None,
        })
        .collect();
    normals.last().is_some_and(|n| *n == "globalmount")
        || normals
            .windows(3)
            .any(|w| w[0] == "plugins" && w[1] == "kubernetes.io" && w[2] == "csi")
}

/// Best-effort read of `<state_dir>/mounts/<mount_id>.json` persisted alongside the registry.
fn load_mount_descriptor(
    state_file: &Path,
    mount_id: &str,
) -> Option<shared_mount::SharedMountRecord> {
    let path = shared_mount::mount_descriptors_dir(state_file).join(format!("{mount_id}.json"));
    let body = std::fs::read(&path).ok()?;
    serde_json::from_slice(&body).ok()
}

/// Find all surviving staging bind mounts in `entries` backed by `shared_entry`
/// (matching `dev_id`, `fstype`, and child `fs_root`, excluding publish mounts,
/// paths under `shared_root`, and unrelated non-staging bind mounts).
fn collect_surviving_staged_paths_for_shared(
    entries: &[MountEntry],
    shared_root: &Path,
    shared_entry: &MountEntry,
    known_mounts: &BTreeMap<String, MountRecord>,
    descriptor_staged_paths: Option<&BTreeMap<String, String>>,
) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for ent in entries {
        if ent.mount_point == shared_entry.mount_point
            || Path::new(&ent.mount_point).starts_with(shared_root)
        {
            continue;
        }
        if ent.dev_id != shared_entry.dev_id || ent.fstype != shared_entry.fstype {
            continue;
        }
        let Some(vol_from_root) =
            child_volume_under_shared_fs_root(&shared_entry.fs_root, &ent.fs_root)
        else {
            continue;
        };
        if let Some(known) = known_mounts.get(&ent.mount_point) {
            if known.kind == "publish" {
                continue;
            }
            out.insert(ent.mount_point.clone(), known.volume_id.clone());
        } else if !is_kubelet_publish_path(&ent.mount_point) {
            if let Some(desc_vol) = descriptor_staged_paths.and_then(|m| m.get(&ent.mount_point)) {
                out.insert(ent.mount_point.clone(), desc_vol.clone());
            } else if is_kubelet_staging_path(&ent.mount_point) {
                out.insert(ent.mount_point.clone(), vol_from_root);
            }
        }
    }
    out
}

/// Reconcile surviving DTFS shared mounts under `shared_root` and their staged bind mounts
/// against `state` using `/proc/self/mountinfo` text (`F-P1-17`).
///
/// Reconstructs missing `shared_mounts` records, populates `staged_paths` from surviving
/// bind mounts, and backfills `shared_mount_id` on stage `MountRecord`s so restart
/// adoption never lets unstaging one PVC tear down a shared mount underneath surviving pods.
fn reconcile_shared_mounts_from_mountinfo_text(
    state: &mut Registry,
    shared_root: &Path,
    default_cache_root: &Path,
    state_file: &Path,
    mountinfo_text: &str,
) -> bool {
    let entries = parse_mountinfo_entries(mountinfo_text);
    let norm_shared_root = PathBuf::from(normalize_mount_path_lexical(
        &shared_root.to_string_lossy(),
    ));
    let mut shared_entries: Vec<(String, MountEntry)> = Vec::new();
    for ent in &entries {
        if !is_dtfs(&ent.fstype) {
            continue;
        }
        let mp = Path::new(&ent.mount_point);
        if mp.parent() == Some(norm_shared_root.as_path()) {
            if let Some(mid) = mp.file_name().and_then(|n| n.to_str()) {
                if !mid.is_empty() {
                    shared_entries.push((mid.to_owned(), ent.clone()));
                }
            }
        }
    }
    if shared_entries.is_empty() {
        return false;
    }

    let mut changed = false;
    for (mount_id, shared_ent) in &shared_entries {
        let desc = load_mount_descriptor(state_file, mount_id);
        let surviving = collect_surviving_staged_paths_for_shared(
            &entries,
            &norm_shared_root,
            shared_ent,
            &state.mounts,
            desc.as_ref().map(|d| &d.staged_paths),
        );
        if let Some(rec) = state.shared_mounts.get_mut(mount_id) {
            if rec.dev_id != shared_ent.dev_id {
                rec.dev_id = shared_ent.dev_id.clone();
                changed = true;
            }
            for (stage_p, vol_id) in &surviving {
                if !rec.staged_paths.contains_key(stage_p) {
                    rec.staged_paths.insert(stage_p.clone(), vol_id.clone());
                    changed = true;
                }
            }
        } else {
            let mut adopted = desc.unwrap_or_else(|| {
                let driver = if shared_ent.fstype == "fuse.dtfs" {
                    "fuse".to_owned()
                } else {
                    "kernel".to_owned()
                };
                shared_mount::SharedMountRecord {
                    mount_id: mount_id.clone(),
                    driver,
                    mount_key: "default".to_owned(),
                    host_mountpoint: shared_ent.mount_point.clone(),
                    dev_id: shared_ent.dev_id.clone(),
                    daemon_pid: None,
                    metrics_addr: None,
                    dtf1_addr: None,
                    cache_path: default_cache_root
                        .join(mount_id)
                        .to_string_lossy()
                        .into_owned(),
                    cache_disk_bytes: 0,
                    cache_memory_bytes: 0,
                    ram_read_bytes: 0,
                    ram_write_bytes: 0,
                    read_bps: None,
                    write_bps: None,
                    cpu_limit_milli: None,
                    cgroup_path: None,
                    max_conn_pool: 0,
                    exclusive: false,
                    server_root: "/volumes".to_owned(),
                    staged_paths: BTreeMap::new(),
                }
            });
            adopted.host_mountpoint = shared_ent.mount_point.clone();
            adopted.dev_id = shared_ent.dev_id.clone();
            // Retain only descriptor staged paths that are still mounted or recorded as stage.
            adopted.staged_paths.retain(|k, _| {
                surviving.contains_key(k)
                    || state.mounts.get(k).is_some_and(|m| m.kind == "stage")
            });
            for (stage_p, vol_id) in &surviving {
                adopted
                    .staged_paths
                    .entry(stage_p.clone())
                    .or_insert_with(|| vol_id.clone());
            }
            state.shared_mounts.insert(mount_id.clone(), adopted);
            changed = true;
        }
        for stage_p in surviving.keys() {
            if let Some(rec) = state.mounts.get_mut(stage_p) {
                if rec.kind == "stage" && rec.shared_mount_id.is_none() {
                    rec.shared_mount_id = Some(mount_id.clone());
                    changed = true;
                }
            }
        }
    }
    changed
}

/// Read-only lookup of the shared `mount_id` under `shared_root` that backs `stage_entry`
/// (matching `dev_id`, `fstype`, and child `fs_root`) without mutating registry state.
fn find_shared_mount_id_for_stage(
    shared_root: &Path,
    mountinfo_text: &str,
    stage_entry: &MountEntry,
) -> Option<String> {
    let entries = parse_mountinfo_entries(mountinfo_text);
    let norm_shared_root = PathBuf::from(normalize_mount_path_lexical(
        &shared_root.to_string_lossy(),
    ));
    for ent in &entries {
        if !is_dtfs(&ent.fstype) {
            continue;
        }
        let mp = Path::new(&ent.mount_point);
        if mp.parent() != Some(norm_shared_root.as_path()) {
            continue;
        }
        if ent.dev_id == stage_entry.dev_id
            && ent.fstype == stage_entry.fstype
            && child_volume_under_shared_fs_root(&ent.fs_root, &stage_entry.fs_root).is_some()
        {
            if let Some(mid) = mp.file_name().and_then(|n| n.to_str()) {
                if !mid.is_empty() {
                    return Some(mid.to_owned());
                }
            }
        }
    }
    None
}

/// Match one staging `MountEntry` against active shared host mounts under `shared_root`
/// (adopting the shared mount + all its surviving `staged_paths` into `state` if missing)
/// and return the matched `shared_mount_id` (`F-P1-17`).
fn adopt_shared_mount_for_stage(
    state: &mut Registry,
    shared_root: &Path,
    default_cache_root: &Path,
    state_file: &Path,
    mountinfo_text: &str,
    stage_entry: &MountEntry,
    stage_key: &str,
    volume_id: &str,
) -> Option<String> {
    reconcile_shared_mounts_from_mountinfo_text(
        state,
        shared_root,
        default_cache_root,
        state_file,
        mountinfo_text,
    );
    let matched_mid = find_shared_mount_id_for_stage(shared_root, mountinfo_text, stage_entry);
    if let Some(ref mid) = matched_mid {
        if let Some(shared_rec) = state.shared_mounts.get_mut(mid) {
            shared_rec
                .staged_paths
                .insert(stage_key.to_owned(), volume_id.to_owned());
            shared_mount::write_mount_descriptor(state_file, shared_rec);
        }
    }
    matched_mid
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MountHealth {
    Healthy,
    Dead(i32),
    OtherError(i32),
}

const MOUNT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_BLOCKING_PROBES: usize = 32;

struct InflightProbeEntry {
    wedged: AtomicBool,
    completed: AtomicBool,
    done: tokio::sync::Notify,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ProbeAcquireError {
    /// This specific `path` already has a wedged (timed-out) blocking syscall in flight.
    WedgedPath,
    /// Global blocking-probe semaphore saturated by unrelated mounts (never implies this
    /// unprobed mount is dead!).
    PoolSaturated,
}

static INFLIGHT_BLOCKING_PROBES: OnceLock<std::sync::Mutex<HashMap<PathBuf, Arc<InflightProbeEntry>>>> =
    OnceLock::new();
static BLOCKING_PROBE_SEMAPHORE: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();

fn inflight_blocking_probes() -> &'static std::sync::Mutex<HashMap<PathBuf, Arc<InflightProbeEntry>>> {
    INFLIGHT_BLOCKING_PROBES.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn blocking_probe_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    BLOCKING_PROBE_SEMAPHORE
        .get_or_init(|| Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_BLOCKING_PROBES)))
}

/// Per-path deduplication and bounded concurrency guard for blocking FUSE syscalls
/// (`stat`, `statfs`, `statvfs`). Held inside the `spawn_blocking` closure so that a
/// wedged mount never spawns repeated OS threads or exhausts Tokio's blocking pool, while
/// healthy concurrent probes on the same path wait cleanly up to `timeout` instead of
/// falsely reporting `MountHealth::Dead` (`F-P1-16`).
struct InflightProbeGuard {
    key: PathBuf,
    entry: Arc<InflightProbeEntry>,
    _permit: tokio::sync::OwnedSemaphorePermit,
}

impl Drop for InflightProbeGuard {
    fn drop(&mut self) {
        {
            let mut map = inflight_blocking_probes()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if map
                .get(&self.key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.entry))
            {
                map.remove(&self.key);
            }
            self.entry.completed.store(true, Ordering::Release);
        }
        self.entry.done.notify_waiters();
    }
}

async fn acquire_inflight_probe_guard_with_sem(
    path: &Path,
    deadline: tokio::time::Instant,
    sem: &Arc<tokio::sync::Semaphore>,
) -> Result<InflightProbeGuard, ProbeAcquireError> {
    let key = PathBuf::from(normalize_mount_path_lexical(&path.to_string_lossy()));
    loop {
        let existing = {
            let map = inflight_blocking_probes()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            map.get(&key).cloned()
        };
        if let Some(existing) = existing {
            if existing.wedged.load(Ordering::Acquire) {
                return Err(ProbeAcquireError::WedgedPath);
            }
            // Healthy probe currently in flight for this path: register waiter BEFORE
            // re-checking `completed`/`wedged` (Dekker-ordered with Drop & timeout) and
            // await completion up to `deadline`.
            let notified = existing.done.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if existing.completed.load(Ordering::Acquire) {
                continue;
            }
            if existing.wedged.load(Ordering::Acquire) {
                return Err(ProbeAcquireError::WedgedPath);
            }
            let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
            if rem.is_zero() {
                existing.wedged.store(true, Ordering::Release);
                existing.done.notify_waiters();
                return Err(ProbeAcquireError::WedgedPath);
            }
            match tokio::time::timeout(rem, notified).await {
                Ok(()) => continue,
                Err(_) => {
                    if existing.completed.load(Ordering::Acquire) {
                        continue;
                    }
                    existing.wedged.store(true, Ordering::Release);
                    existing.done.notify_waiters();
                    return Err(ProbeAcquireError::WedgedPath);
                }
            }
        }

        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        let permit = if rem.is_zero() {
            match Arc::clone(sem).try_acquire_owned() {
                Ok(p) => p,
                Err(_) => return Err(ProbeAcquireError::PoolSaturated),
            }
        } else {
            match tokio::time::timeout(rem, Arc::clone(sem).acquire_owned()).await {
                Ok(Ok(p)) => p,
                _ => return Err(ProbeAcquireError::PoolSaturated),
            }
        };

        let entry = Arc::new(InflightProbeEntry {
            wedged: AtomicBool::new(false),
            completed: AtomicBool::new(false),
            done: tokio::sync::Notify::new(),
        });
        {
            let mut map = inflight_blocking_probes()
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = map.get(&key) {
                if existing.wedged.load(Ordering::Acquire) {
                    return Err(ProbeAcquireError::WedgedPath);
                }
                // Another healthy probe raced in while we acquired `permit`: release our
                // permit and loop back to await `existing.done` instead of failing falsely.
                drop(map);
                drop(permit);
                continue;
            }
            map.insert(key.clone(), Arc::clone(&entry));
        }
        return Ok(InflightProbeGuard {
            key,
            entry,
            _permit: permit,
        });
    }
}

/// Probe a mountpoint with `stat(2)` to detect disconnected/broken FUSE mounts
/// (`ENOTCONN`, `EIO`, `ESTALE`) without calling `canonicalize()`.
fn probe_mount_health(path: &Path) -> MountHealth {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return MountHealth::OtherError(libc::EINVAL);
    };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `cpath` is NUL-terminated and `st` points to writable stat storage.
    if unsafe { libc::stat(cpath.as_ptr(), st.as_mut_ptr()) } != 0 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return if matches!(code, libc::ENOTCONN | libc::EIO | libc::ESTALE) {
            MountHealth::Dead(code)
        } else {
            MountHealth::OtherError(code)
        };
    }
    // `stat(mountpoint)` can hit VFS root `attr_timeout` cache immediately after a FUSE
    // daemon crashes; `statfs(2)` always dispatches `FUSE_STATFS` to `/dev/fuse` and
    // instantaneously surfaces `ENOTCONN` on any dead FUSE transport.
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `cpath` is NUL-terminated and `sfs` points to writable statfs storage.
    if unsafe { libc::statfs(cpath.as_ptr(), sfs.as_mut_ptr()) } != 0 {
        let code = std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        return if matches!(code, libc::ENOTCONN | libc::EIO | libc::ESTALE) {
            MountHealth::Dead(code)
        } else {
            MountHealth::OtherError(code)
        };
    }
    MountHealth::Healthy
}

/// Run a blocking mount health probe on Tokio's blocking pool with a bounded timeout,
/// per-path wedged deduplication, and global concurrency cap (`F-P1-16`).
/// - Healthy concurrent probes on the same path wait up to `timeout` instead of returning `Dead`.
/// - Already-wedged paths fail fast with `MountHealth::Dead(ETIMEDOUT)` without spawning threads.
/// - Global semaphore saturation from *other* wedged mounts returns `MountHealth::OtherError(EAGAIN)`
///   (never `Dead`) so `is_mount_dead_async` never `umount -l`s an unprobed healthy volume.
async fn run_blocking_health_probe_with_sem<F>(
    path: &Path,
    probe: F,
    timeout: Duration,
    sem: &Arc<tokio::sync::Semaphore>,
) -> MountHealth
where
    F: FnOnce() -> MountHealth + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let guard = match acquire_inflight_probe_guard_with_sem(path, deadline, sem).await {
        Ok(g) => g,
        Err(ProbeAcquireError::WedgedPath) => return MountHealth::Dead(libc::ETIMEDOUT),
        Err(ProbeAcquireError::PoolSaturated) => return MountHealth::OtherError(libc::EAGAIN),
    };
    let entry = Arc::clone(&guard.entry);
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let handle = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        probe()
    });
    match tokio::time::timeout(rem, handle).await {
        Ok(Ok(health)) => health,
        Ok(Err(_)) => MountHealth::Dead(libc::EIO),
        Err(_) => {
            entry.wedged.store(true, Ordering::Release);
            entry.done.notify_waiters();
            MountHealth::Dead(libc::ETIMEDOUT)
        }
    }
}

async fn run_blocking_health_probe<F>(path: &Path, probe: F, timeout: Duration) -> MountHealth
where
    F: FnOnce() -> MountHealth + Send + 'static,
{
    run_blocking_health_probe_with_sem(path, probe, timeout, blocking_probe_semaphore()).await
}

async fn probe_mount_health_async(path: &Path) -> MountHealth {
    let owned = path.to_path_buf();
    run_blocking_health_probe(path, move || probe_mount_health(&owned), MOUNT_PROBE_TIMEOUT).await
}

async fn is_mount_healthy_async(path: &Path) -> bool {
    matches!(probe_mount_health_async(path).await, MountHealth::Healthy)
}

async fn is_mount_dead_async(path: &Path) -> bool {
    matches!(probe_mount_health_async(path).await, MountHealth::Dead(_))
}

#[cfg(test)]
fn is_mount_healthy(path: &Path) -> bool {
    matches!(probe_mount_health(path), MountHealth::Healthy)
}
#[cfg(test)]
fn is_mount_dead(path: &Path) -> bool {
    matches!(probe_mount_health(path), MountHealth::Dead(_))
}
/// Lazy-unmount a dead (`ENOTCONN`/`EIO`/`ESTALE`) mount cleanly without ever
/// calling `canonicalize()` on the dead mountpoint.
async fn force_unmount_dead_mount(path: &Path) -> Result<(), Status> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let cpath = CString::new(path.as_os_str().as_bytes())
        .map_err(|_| invalid("NUL in unmount path"))?;
    // SAFETY: `cpath` is NUL-terminated; MNT_DETACH performs a lazy unmount.
    let rc = unsafe { libc::umount2(cpath.as_ptr(), libc::MNT_DETACH) };
    if rc == 0 {
        return Ok(());
    }
    let umount_err = std::io::Error::last_os_error();
    if matches!(
        umount_err.raw_os_error(),
        Some(libc::EINVAL | libc::ENOENT)
    ) {
        return Ok(());
    }
    for (bin, args) in [
        ("fusermount3", vec!["-uz", "--"]),
        ("fusermount", vec!["-uz", "--"]),
        ("umount", vec!["-l"]),
    ] {
        let mut cmd = Command::new(bin);
        for a in args {
            cmd.arg(a);
        }
        cmd.arg(path).kill_on_drop(true);
        if let Ok(Ok(status)) = tokio::time::timeout(Duration::from_secs(15), cmd.status()).await {
            if status.success() {
                return Ok(());
            }
        }
    }
    if Driver::mount_info(path)?.is_none() {
        return Ok(());
    }
    Err(internal(format!(
        "failed to lazy-unmount dead mount {}: {umount_err}",
        path.display()
    )))
}
static RO_HOP_COUNTER: AtomicU64 = AtomicU64::new(0);
/// Create a read-only bind mount at `target` whose `MNT_READONLY` flag propagates
/// atomically across `Bidirectional` mount propagation into the host mount namespace.
///
/// On Linux, `mount --bind src target` followed by `mount -o remount,bind,ro target`
/// only flips `MNT_READONLY` on the calling mount namespace's vfsmount and leaves
/// shared peer mounts on the host `rw`. Binding `source` onto a private temporary
/// hop, flipping the hop `ro`, and then binding the already-`ro` hop onto `target`
/// propagates `MNT_READONLY` into every shared peer mount (including the host
/// kubelet publish directory).
async fn bind_mount_readonly(source: &Path, target: &Path) -> Result<(), Status> {
    let seq = RO_HOP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_root = std::env::temp_dir().join(format!("dtfs-csi-ro-{}-{seq}", std::process::id()));
    let hop = tmp_root.join("m");
    std::fs::create_dir_all(&tmp_root).map_err(internal)?;

    let mut tmp_mounted = false;
    let mut hop_mounted = false;

    let res: Result<(), Status> = async {
        Driver::command(
            Command::new("mount")
                .arg("--bind")
                .arg(&tmp_root)
                .arg(&tmp_root),
        )
        .await?;
        tmp_mounted = true;
        Driver::command(Command::new("mount").arg("--make-private").arg(&tmp_root)).await?;
        std::fs::create_dir_all(&hop).map_err(internal)?;
        Driver::command(Command::new("mount").arg("--bind").arg(source).arg(&hop)).await?;
        hop_mounted = true;
        Driver::command(
            Command::new("mount")
                .args(["-o", "remount,bind,ro"])
                .arg(&hop),
        )
        .await?;
        Driver::command(Command::new("mount").arg("--bind").arg(&hop).arg(target)).await?;
        Ok(())
    }
    .await;

    if hop_mounted {
        let _ = Driver::command(Command::new("umount").arg(&hop)).await;
    }
    if tmp_mounted {
        let _ = Driver::command(Command::new("umount").arg(&tmp_root)).await;
    }
    let _ = std::fs::remove_dir_all(&tmp_root);
    res
}
fn statvfs_path(path: &Path) -> Result<libc::statvfs, Status> {
    use std::os::unix::ffi::OsStrExt;
    let cpath =
        std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("NUL in path"))?;
    let mut stats = std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: cpath is NUL terminated; stats points to writable, suitably aligned storage.
    if unsafe { libc::statvfs(cpath.as_ptr(), stats.as_mut_ptr()) } != 0 {
        let err = std::io::Error::last_os_error();
        if matches!(
            err.raw_os_error(),
            Some(libc::ENOTCONN | libc::EIO | libc::ESTALE)
        ) {
            return Err(Status::unavailable(format!(
                "DTFS mount at {} is unhealthy: {err}",
                path.display()
            )));
        }
        return Err(internal(err));
    }
    // SAFETY: successful statvfs initialized every field.
    Ok(unsafe { stats.assume_init() })
}

/// Run blocking `statvfs(3)` on Tokio's blocking pool with a bounded timeout, per-path
/// wedged deduplication, and global concurrency cap (`F-P1-16`).
async fn run_blocking_statvfs_with_sem<F>(
    probe: F,
    path: &Path,
    timeout: Duration,
    sem: &Arc<tokio::sync::Semaphore>,
) -> Result<libc::statvfs, Status>
where
    F: FnOnce() -> Result<libc::statvfs, Status> + Send + 'static,
{
    let deadline = tokio::time::Instant::now() + timeout;
    let guard = match acquire_inflight_probe_guard_with_sem(path, deadline, sem).await {
        Ok(g) => g,
        Err(ProbeAcquireError::WedgedPath) => {
            return Err(Status::deadline_exceeded(format!(
                "statvfs probe already wedged for {}",
                path.display()
            )));
        }
        Err(ProbeAcquireError::PoolSaturated) => {
            return Err(Status::deadline_exceeded(format!(
                "statvfs probe pool saturated while waiting for {}",
                path.display()
            )));
        }
    };
    let entry = Arc::clone(&guard.entry);
    let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
    let handle = tokio::task::spawn_blocking(move || {
        let _guard = guard;
        probe()
    });
    match tokio::time::timeout(rem, handle).await {
        Ok(Ok(res)) => res,
        Ok(Err(err)) => Err(internal(format!("statvfs worker failed: {err}"))),
        Err(_) => {
            entry.wedged.store(true, Ordering::Release);
            entry.done.notify_waiters();
            Err(Status::deadline_exceeded(format!(
                "statvfs timed out after {}s on {}",
                timeout.as_secs(),
                path.display()
            )))
        }
    }
}

async fn run_blocking_statvfs<F>(
    probe: F,
    path: &Path,
    timeout: Duration,
) -> Result<libc::statvfs, Status>
where
    F: FnOnce() -> Result<libc::statvfs, Status> + Send + 'static,
{
    run_blocking_statvfs_with_sem(probe, path, timeout, blocking_probe_semaphore()).await
}

async fn statvfs_path_async(path: &Path) -> Result<libc::statvfs, Status> {
    let owned = path.to_path_buf();
    run_blocking_statvfs(move || statvfs_path(&owned), path, MOUNT_PROBE_TIMEOUT).await
}
fn decode_mount(s: &str) -> String {
    s.replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}
#[tonic::async_trait]
impl identity_server::Identity for Driver {
    async fn get_plugin_info(
        &self,
        _: Request<GetPluginInfoRequest>,
    ) -> Reply<GetPluginInfoResponse> {
        Ok(Response::new(GetPluginInfoResponse {
            name: self.driver_name.clone(),
            vendor_version: env!("CARGO_PKG_VERSION").into(),
            manifest: Default::default(),
        }))
    }
    async fn get_plugin_capabilities(
        &self,
        _: Request<GetPluginCapabilitiesRequest>,
    ) -> Reply<GetPluginCapabilitiesResponse> {
        // B11-C4: the advertised set and `--print-capabilities` come from the
        // same ledger constants, so the manifest cannot drift from what the
        // plugin answers.
        Ok(Response::new(GetPluginCapabilitiesResponse {
            capabilities: capabilities::PLUGIN_SERVICE_CAPABILITIES
                .iter()
                .map(|value| PluginCapability {
                    r#type: Some(plugin_capability::Type::Service(
                        plugin_capability::Service { r#type: *value },
                    )),
                })
                .collect(),
        }))
    }
    async fn probe(&self, _: Request<ProbeRequest>) -> Reply<ProbeResponse> {
        // csi-test v5.6.0 (identity.go:84-100) accepts only OK or
        // FAILED_PRECONDITION from Probe; a backend status-RPC failure used to
        // surface as UNAVAILABLE and failed the spec under any transient
        // blip. CSI semantics prefer reporting not-ready over an error.
        if self.http_enabled {
            match self.rpc("status", json!({})).await {
                Ok(_) => {}
                Err(_) => {
                    return Ok(Response::new(ProbeResponse { ready: Some(false) }));
                }
            }
        }
        Ok(Response::new(ProbeResponse { ready: Some(true) }))
    }
}
#[tonic::async_trait]
impl controller_server::Controller for Driver {
    async fn create_volume(
        &self,
        request: Request<CreateVolumeRequest>,
    ) -> Reply<CreateVolumeResponse> {
        let q = request.into_inner();
        required(&q.name, "name is required")?;
        capabilities(&q.volume_capabilities)?;
        if q.name.len() > 255 {
            return Err(invalid("name too long"));
        }
        if !q.mutable_parameters.is_empty() {
            return Err(invalid("mutable_parameters are not supported"));
        }
        let params: BTreeMap<_, _> = q.parameters.into_iter().collect();
        validate_parameters(&params)?;
        let requested_driver = params.get("driver").map(String::as_str).unwrap_or("fuse");
        self.require_driver_enabled(requested_driver)?;
        let capacity = q
            .capacity_range
            .as_ref()
            .map(|c| c.required_bytes)
            .unwrap_or(0);
        if capacity < 0
            || q.capacity_range
                .as_ref()
                .map(|c| c.limit_bytes > 0 && capacity > c.limit_bytes)
                .unwrap_or(false)
        {
            return Err(invalid("invalid capacity range"));
        }
        // The `.csidata` layout clones from `snap-from` (next batch), never
        // from an arbitrary VolumeContentSource: server clone_tree would copy
        // the source root's mode/ownership into the reserved root, violating
        // the 0700 root:root contract (prd/csidata-pv-design.md §6).
        let csidata = params.get("csidata").map(String::as_str) == Some("true");
        if csidata && q.volume_content_source.is_some() {
            return Err(Status::failed_precondition(
                "csidata volumes are cloned from snap-from, not volume_content_source",
            ));
        }
        let content_source = q.volume_content_source.clone();
        let source_of = |state: &Registry| -> Result<String, Status> {
            match content_source.as_ref().and_then(|x| x.r#type.as_ref()) {
                Some(volume_content_source::Type::Volume(v)) => {
                    let record = state
                        .volumes
                        .get(&v.volume_id)
                        .ok_or_else(|| Status::not_found("source volume"))?;
                    // Cloning from a volume whose provisioning never completed
                    // (ready=false leftover) would copy a partial tree.
                    if !record.ready {
                        return Err(Status::failed_precondition(
                            "source volume provisioning is not complete",
                        ));
                    }
                    Ok(record.path.clone())
                }
                Some(volume_content_source::Type::Snapshot(s)) => {
                    let record = state
                        .snapshots
                        .get(&s.snapshot_id)
                        .ok_or_else(|| Status::not_found("source snapshot"))?;
                    // B11-C4: restore only from a durable snapshot.
                    ensure_restorable_snapshot(record)?;
                    Ok(record.path.clone())
                }
                None => Ok(String::new()),
            }
        };
        // H6: the common replay path is answered from memory only.
        {
            let state = self.state.lock().await;
            let source = source_of(&state)?;
            let existing = if csidata {
                state.volumes.values().find(|v| v.name == q.name).cloned()
            } else {
                state.volumes.get(&id("vol", &q.name)).cloned()
            };
            if let Some(v) = &existing {
                if v.capacity != capacity || v.parameters != params || v.source != source {
                    return Err(Status::already_exists(
                        "same name has different create parameters",
                    ));
                }
                if v.ready {
                    return Ok(Response::new(CreateVolumeResponse {
                        volume: Some(volume(v)),
                    }));
                }
            }
        }
        // H6: creates for one volume name serialize; the provisioning RPCs
        // run with no registry mutex held.
        let name_key = self.op_lock(&format!("name:{}", q.name));
        let _name_guard = name_key.lock().await;
        let mut state = self.state.lock().await;
        let source = source_of(&state)?;
        let existing = if csidata {
            state.volumes.values().find(|v| v.name == q.name).cloned()
        } else {
            state.volumes.get(&id("vol", &q.name)).cloned()
        };
        if let Some(v) = &existing {
            if v.capacity != capacity || v.parameters != params || v.source != source {
                return Err(Status::already_exists(
                    "same name has different create parameters",
                ));
            }
            if v.ready {
                return Ok(Response::new(CreateVolumeResponse {
                    volume: Some(volume(v)),
                }));
            }
        }
        let retry = existing.is_some();
        if !retry && state.volumes.len() >= 10000 {
            return Err(Status::resource_exhausted("volume registry limit"));
        }
        let mut vid = match &existing {
            Some(v) => v.id.clone(),
            None if csidata => format!("{CSIDATA_PREFIX}{}", random_id8()?),
            None => id("vol", &q.name),
        };
        let mut path = volume_root_for_params(&vid, &params)
            .ok_or_else(|| internal("registry carries an invalid volume handle"))?;
        if !retry {
            // Reserve the name before the backend work so a concurrent create
            // observes the ready=false record and resumes instead of racing a
            // second tree.
            state.volumes.insert(
                vid.clone(),
                VolumeRecord {
                    id: vid.clone(),
                    name: q.name.clone(),
                    path: path.clone(),
                    capacity,
                    parameters: params.clone(),
                    source: source.clone(),
                    ready: false,
                },
            );
            self.persist(&state)?;
        }
        drop(state);
        if !retry {
            let mut redraws = 0u32;
            loop {
                match self.rpc("stat", json!({"path":path})).await {
                    Err(e) if e.code() == tonic::Code::NotFound => break,
                    Ok(_) if csidata && redraws < 32 => {
                        redraws += 1;
                        let mut state = self.state.lock().await;
                        state.volumes.remove(&vid);
                        vid = format!("{CSIDATA_PREFIX}{}", random_id8()?);
                        path = volume_root(&vid).expect("csidata handle has a root");
                        state.volumes.insert(
                            vid.clone(),
                            VolumeRecord {
                                id: vid.clone(),
                                name: q.name.clone(),
                                path: path.clone(),
                                capacity,
                                parameters: params.clone(),
                                source: source.clone(),
                                ready: false,
                            },
                        );
                        self.persist(&state)?;
                    }
                    Ok(_) => {
                        let mut state = self.state.lock().await;
                        state.volumes.remove(&vid);
                        let _ = self.persist(&state);
                        return Err(Status::already_exists(
                            "backend target already exists without a provisioning record",
                        ));
                    }
                    Err(e) => {
                        let mut state = self.state.lock().await;
                        state.volumes.remove(&vid);
                        let _ = self.persist(&state);
                        return Err(e);
                    }
                }
            }
            if redraws >= 32 {
                let mut state = self.state.lock().await;
                state.volumes.remove(&vid);
                let _ = self.persist(&state);
                return Err(Status::resource_exhausted("csidata id space exhausted"));
            }
            let root_init = if csidata {
                self.ensure_private_dir(CSIDATA_ROOT).await
            } else {
                let sc_parent =
                    shared_mount::shared_server_root_for_params(requested_driver, &params);
                if sc_parent != "/volumes" {
                    match self.ensure_dir("/volumes").await {
                        Ok(()) => self.ensure_dir(&sc_parent).await,
                        Err(e) => Err(e),
                    }
                } else {
                    self.ensure_dir("/volumes").await
                }
            };
            if let Err(e) = root_init {
                let mut state = self.state.lock().await;
                state.volumes.remove(&vid);
                let _ = self.persist(&state);
                return Err(e);
            }
        }
        let provisioning = async {
            if source.is_empty() {
                if csidata {
                    self.ensure_private_dir(&path).await?;
                } else {
                    self.ensure_dir(&path).await?;
                }
            } else {
                match self
                    .rpc_long("clone", json!({"source":source,"target":path}))
                    .await
                {
                    Ok(_) => {}
                    Err(e) if retry && e.code() == tonic::Code::AlreadyExists => {}
                    Err(e) => return Err(e),
                }
            }
            if capacity > 0 {
                self.rpc("quota_set", json!({"path":path,"bytes":capacity}))
                    .await?;
            }
            if let Some(entries) = params.get("list_entries") {
                self.rpc("list_limit_set",json!({"path":path,"entries":entries.parse::<u64>().map_err(|_|invalid("invalid list entries"))?})).await?;
            }
            if !source.is_empty() {
                // B5: `clone` does not sync server metadata, so ready=true is
                // only reported after an explicit fsync of the cloned tree.
                self.rpc_long("fsync", json!({"path":path})).await?;
            }
            Ok(())
        }
        .await;
        if let Err(e) = provisioning {
            // B3: roll back a failed clone/quota/limit. Leaving the ready=false
            // record behind would lock the volume name forever; the target
            // tree (possibly a completed clone or an empty directory) is
            // removed before the record so a same-name retry starts clean.
            // Keep the ready=false record when the tree could not be removed:
            // deleting it would leave an orphaned backend directory that locks
            // the deterministic name on the next attempt (orphan adoption is
            // refused).
            let cleaned = match self.rpc_long("remove_tree", json!({"path":path})).await {
                Ok(_) => true,
                Err(cleanup) if cleanup.code() == tonic::Code::NotFound => true,
                Err(cleanup) => {
                    eprintln!(
                        "dtfs-csi: rollback cleanup of {path} failed, keeping the record for retry: {}",
                        cleanup.message()
                    );
                    false
                }
            };
            let mut state = self.state.lock().await;
            if cleaned {
                state.volumes.remove(&vid);
            }
            let _ = self.persist(&state);
            return Err(e);
        }
        let v = VolumeRecord {
            id: vid.clone(),
            name: q.name,
            path,
            capacity,
            parameters: params,
            source,
            ready: true,
        };
        let mut state = self.state.lock().await;
        state.volumes.insert(vid, v.clone());
        self.persist(&state)?;
        Ok(Response::new(CreateVolumeResponse {
            volume: Some(volume(&v)),
        }))
    }

    async fn delete_volume(
        &self,
        request: Request<DeleteVolumeRequest>,
    ) -> Reply<DeleteVolumeResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        // H6: read the record under the registry lock, remove the backend tree
        // with no lock held, then commit the registry change.
        let record = {
            let state = self.state.lock().await;
            state.volumes.get(&q.volume_id).cloned()
        };
        if let Some(v) = record {
            let name_key = self.op_lock(&format!("name:{}", v.name));
            let _guard = name_key.lock().await;
            match self.rpc_long("remove_tree", json!({"path":v.path})).await {
                Ok(_) => {}
                Err(e) if e.code() == tonic::Code::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut state = self.state.lock().await;
            state.volumes.remove(&q.volume_id);
            self.persist(&state)?;
        }
        Ok(Response::new(DeleteVolumeResponse {}))
    }

    async fn validate_volume_capabilities(
        &self,
        request: Request<ValidateVolumeCapabilitiesRequest>,
    ) -> Reply<ValidateVolumeCapabilitiesResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id is required")?;
        if !self
            .state
            .lock()
            .await
            .volumes
            .get(&q.volume_id)
            .map(|v| v.ready)
            .unwrap_or(false)
        {
            return Err(Status::not_found("ready volume"));
        }
        if !q.mutable_parameters.is_empty() {
            return Err(invalid("mutable_parameters are not supported"));
        }
        validate_parameters(&q.parameters.clone().into_iter().collect())?;
        // csi-test v5.6.0: an empty capability list must be INVALID_ARGUMENT
        // ("should fail when no volume capabilities are provided"); the
        // unsupported-capability form below keeps the spec's
        // confirmed=null + message shape.
        if q.volume_capabilities.is_empty() {
            return Err(invalid("volume_capabilities is required"));
        }
        if let Err(e) = capabilities(&q.volume_capabilities) {
            return Ok(Response::new(ValidateVolumeCapabilitiesResponse {
                confirmed: None,
                message: e.message().into(),
            }));
        }
        Ok(Response::new(ValidateVolumeCapabilitiesResponse {
            confirmed: Some(validate_volume_capabilities_response::Confirmed {
                volume_context: q.volume_context,
                volume_capabilities: q.volume_capabilities,
                parameters: q.parameters,
                mutable_parameters: q.mutable_parameters,
            }),
            message: String::new(),
        }))
    }
    async fn list_volumes(
        &self,
        request: Request<ListVolumesRequest>,
    ) -> Reply<ListVolumesResponse> {
        let q = request.into_inner();
        if q.max_entries < 0 {
            return Err(invalid("negative max_entries"));
        }
        let start: usize = if q.starting_token.is_empty() {
            0
        } else {
            q.starting_token
                .parse()
                .map_err(|_| Status::aborted("invalid pagination token"))?
        };
        let s = self.state.lock().await;
        let total = s.volumes.values().filter(|v| v.ready).count();
        if start > total {
            return Err(Status::aborted("pagination token out of range"));
        }
        let limit = if q.max_entries == 0 {
            1000
        } else {
            (q.max_entries as usize).min(1000)
        };
        let entries = s
            .volumes
            .values()
            .filter(|v| v.ready)
            .skip(start)
            .take(limit)
            .map(|v| list_volumes_response::Entry {
                volume: Some(volume(v)),
                status: None,
            })
            .collect::<Vec<_>>();
        let end = start + entries.len();
        Ok(Response::new(ListVolumesResponse {
            entries,
            next_token: if end < total {
                end.to_string()
            } else {
                String::new()
            },
        }))
    }
    async fn controller_get_capabilities(
        &self,
        _: Request<ControllerGetCapabilitiesRequest>,
    ) -> Reply<ControllerGetCapabilitiesResponse> {
        // Advertise the implemented file-volume operations; no block attach
        // capability. Shared with `--print-capabilities` (B11-C4 ledger).
        Ok(Response::new(ControllerGetCapabilitiesResponse {
            capabilities: capabilities::CONTROLLER_RPC_CAPABILITIES
                .iter()
                .map(|value| ControllerServiceCapability {
                    r#type: Some(controller_service_capability::Type::Rpc(
                        controller_service_capability::Rpc { r#type: *value },
                    )),
                })
                .collect(),
        }))
    }
    async fn create_snapshot(
        &self,
        request: Request<CreateSnapshotRequest>,
    ) -> Reply<CreateSnapshotResponse> {
        let q = request.into_inner();
        required(&q.name, "snapshot name")?;
        required(&q.source_volume_id, "source_volume_id")?;
        // VolumeSnapshotClass parameters (snapshot-local-clone.md §4.3):
        // `local-first: true|false` and `upload-policy: sync|async`.
        let mut local_first = false;
        let mut async_policy = false;
        for (key, value) in &q.parameters {
            match key.as_str() {
                "local-first" => match value.as_str() {
                    "true" => {
                        local_first = true;
                        async_policy = true;
                    }
                    "false" => {}
                    _ => return Err(invalid("local-first must be true or false")),
                },
                "upload-policy" => match value.as_str() {
                    "sync" => {}
                    "async" => async_policy = true,
                    _ => return Err(invalid("upload-policy must be sync or async")),
                },
                _ => return Err(invalid("unsupported snapshot parameters")),
            }
        }
        let sid = id("snap", &q.name);
        // H6: same-name snapshots serialize on a keyed lock; the registry
        // mutex only covers memory reads/inserts, never the durable RPCs.
        let snap_key = self.op_lock(&format!("snap:{sid}"));
        let _snap_guard = snap_key.lock().await;
        {
            let state = self.state.lock().await;
            if let Some(existing) = state.snapshots.get(&sid) {
                if existing.source_id != q.source_volume_id {
                    return Err(Status::already_exists(
                        "snapshot name belongs to another source",
                    ));
                }
                let record = existing.clone();
                drop(state);
                return Ok(Response::new(CreateSnapshotResponse {
                    snapshot: Some(snapshot(&record)),
                }));
            }
            if state.snapshots.len() >= 10000 {
                return Err(Status::resource_exhausted("snapshot registry limit"));
            }
        }
        let source = {
            let state = self.state.lock().await;
            state
                .volumes
                .get(&q.source_volume_id)
                .ok_or_else(|| Status::not_found("source volume"))?
                .clone()
        };
        let record = if async_policy {
            match self
                .rpc_long("snapshot_begin", json!({"path":source.path,"name":sid}))
                .await
            {
                Ok(begin) => {
                    let token = begin["token"].as_str().unwrap_or_default().to_owned();
                    let created = begin["created_ns"]
                        .as_u64()
                        .map(|t| (t / 1_000_000_000) as i64)
                        .unwrap_or_else(|| {
                            SystemTime::now()
                                .duration_since(UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs() as i64
                        });
                    // Immediate commit: complete when every referenced chunk
                    // exists (the server-side case); otherwise the snapshot
                    // stays UPLOADING until it is READY. B11-C4: the record is
                    // only READY when the backend reports `durable:true`.
                    let (state_name, pct, durable) = match self
                        .rpc_long("snapshot_commit", json!({"name":sid,"token":token}))
                        .await
                    {
                        Ok(commit) => snapshot_status_fields(&commit),
                        Err(e)
                            if e.code() == tonic::Code::Unavailable
                                || e.code() == tonic::Code::Internal =>
                        {
                            ("UPLOADING".to_owned(), 0u8, false)
                        }
                        Err(e) if e.code() == tonic::Code::FailedPrecondition => {
                            ("UPLOADING".to_owned(), 0u8, false)
                        }
                        Err(e) => return Err(e),
                    };
                    SnapshotRecord {
                        id: sid.clone(),
                        name: sid.clone(),
                        source_id: q.source_volume_id,
                        path: format!("snapshot:{sid}"),
                        created,
                        size: source.capacity,
                        state: state_name,
                        pct,
                        local_first,
                        durable,
                    }
                }
                Err(e)
                    if e.code() == tonic::Code::AlreadyExists
                        || e.code() == tonic::Code::DeadlineExceeded =>
                {
                    // H7: converge on a begin that outlived the deadline.
                    let status = match self.rpc("snapshot_status", json!({"name":sid})).await {
                        Ok(status) => status,
                        Err(status_error) => {
                            return Err(if e.code() == tonic::Code::DeadlineExceeded {
                                e
                            } else {
                                status_error
                            });
                        }
                    };
                    let (state_name, pct, durable) = snapshot_status_fields(&status);
                    let created = status["created_ns"]
                        .as_u64()
                        .map(|t| (t / 1_000_000_000) as i64)
                        .unwrap_or(0);
                    SnapshotRecord {
                        id: sid.clone(),
                        name: sid.clone(),
                        source_id: q.source_volume_id,
                        path: format!("snapshot:{sid}"),
                        created,
                        size: source.capacity,
                        state: state_name,
                        pct,
                        local_first,
                        durable,
                    }
                }
                Err(e) => return Err(e),
            }
        } else {
            let result = match self
                .rpc_long("snapshot", json!({"path":source.path,"name":sid}))
                .await
            {
                Ok(result) => result,
                Err(e)
                    if e.code() == tonic::Code::AlreadyExists
                        || e.code() == tonic::Code::DeadlineExceeded =>
                {
                    // H7: a durable snapshot that outlived the client deadline
                    // may still have completed server-side; converge before
                    // failing or resubmitting.
                    let rows = match self.rpc("snapshots", json!({})).await {
                        Ok(rows) => rows,
                        Err(list_error) => {
                            return Err(if e.code() == tonic::Code::DeadlineExceeded {
                                e
                            } else {
                                list_error
                            });
                        }
                    };
                    match find_snapshot(&rows, &sid, &source.path) {
                        Some(row) => row,
                        None if e.code() == tonic::Code::DeadlineExceeded => return Err(e),
                        None => return Err(Status::already_exists("snapshot identity conflict")),
                    }
                }
                Err(e) => return Err(e),
            };
            if result["durable"] != true {
                return Err(Status::failed_precondition(
                    "backend did not confirm durable snapshot",
                ));
            }
            let created = result["created_ns"]
                .as_u64()
                .map(|t| (t / 1_000_000_000) as i64)
                .unwrap_or_else(|| {
                    SystemTime::now()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs() as i64
                });
            SnapshotRecord {
                id: sid.clone(),
                name: sid.clone(),
                source_id: q.source_volume_id,
                path: format!("snapshot:{sid}"),
                created,
                size: source.capacity,
                state: "READY".into(),
                pct: 100,
                local_first,
                // Checked above: the backend answered durable:true.
                durable: true,
            }
        };
        let mut state = self.state.lock().await;
        state.snapshots.insert(sid, record.clone());
        self.persist(&state)?;
        Ok(Response::new(CreateSnapshotResponse {
            snapshot: Some(snapshot(&record)),
        }))
    }

    async fn delete_snapshot(
        &self,
        request: Request<DeleteSnapshotRequest>,
    ) -> Reply<DeleteSnapshotResponse> {
        let q = request.into_inner();
        required(&q.snapshot_id, "snapshot_id")?;
        // H6: no registry lock across the server RPC.
        let record = {
            let state = self.state.lock().await;
            state.snapshots.get(&q.snapshot_id).cloned()
        };
        if let Some(snap) = record {
            let snap_key = self.op_lock(&format!("snap:{}", snap.id));
            let _guard = snap_key.lock().await;
            match self
                .rpc_long("snapshot_delete", json!({"name":snap.name}))
                .await
            {
                Ok(_) => {}
                Err(e) if e.code() == tonic::Code::NotFound => {}
                Err(e) => return Err(e),
            }
            let mut state = self.state.lock().await;
            state.snapshots.remove(&q.snapshot_id);
            self.persist(&state)?;
        }
        Ok(Response::new(DeleteSnapshotResponse {}))
    }

    async fn list_snapshots(
        &self,
        request: Request<ListSnapshotsRequest>,
    ) -> Reply<ListSnapshotsResponse> {
        let q = request.into_inner();
        if q.max_entries < 0 {
            return Err(invalid("negative max_entries"));
        }
        let start: usize = if q.starting_token.is_empty() {
            0
        } else {
            q.starting_token
                .parse()
                .map_err(|_| Status::aborted("invalid pagination token"))?
        };
        // H6: collect pending records under the lock, refresh their states
        // outside it (throttled to one pass per two seconds), merge once.
        let pending: Vec<String> = {
            let state = self.state.lock().await;
            state
                .snapshots
                .values()
                .filter(|snap| {
                    !snap.state.is_empty() && snap.state != "READY" && snap.state != "FAILED"
                })
                .map(|snap| snap.name.clone())
                .collect()
        };
        if !pending.is_empty() && self.snapshot_refresh_due() {
            let mut updates = Vec::new();
            for name in pending {
                if let Ok(status) = self.rpc("snapshot_status", json!({"name":name})).await {
                    updates.push((name, status));
                }
            }
            if !updates.is_empty() {
                let mut state = self.state.lock().await;
                for (name, status) in updates {
                    if let Some(snap) = state.snapshots.get_mut(&name) {
                        // B11-C4: only a backend `durable:true` READY status
                        // flips ready_to_use; a READY string alone does not.
                        let (state_name, pct, durable) = snapshot_status_fields(&status);
                        snap.state = state_name;
                        snap.pct = pct;
                        snap.durable = durable;
                    }
                }
                self.persist(&state)?;
            }
        }
        let s = self.state.lock().await;
        let filtered: Vec<_> = s
            .snapshots
            .values()
            .filter(|s| {
                (q.snapshot_id.is_empty() || q.snapshot_id == s.id)
                    && (q.source_volume_id.is_empty() || q.source_volume_id == s.source_id)
            })
            .collect();
        if start > filtered.len() {
            return Err(Status::aborted("pagination token out of range"));
        }
        let limit = if q.max_entries == 0 {
            1000
        } else {
            (q.max_entries as usize).min(1000)
        };
        let entries = filtered
            .iter()
            .skip(start)
            .take(limit)
            .map(|s| list_snapshots_response::Entry {
                snapshot: Some(snapshot(s)),
            })
            .collect::<Vec<_>>();
        let end = start + entries.len();
        Ok(Response::new(ListSnapshotsResponse {
            entries,
            next_token: if end < filtered.len() {
                end.to_string()
            } else {
                String::new()
            },
        }))
    }

    async fn controller_publish_volume(
        &self,
        _: Request<ControllerPublishVolumeRequest>,
    ) -> Reply<ControllerPublishVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerPublishVolume",
        ))
    }
    async fn controller_unpublish_volume(
        &self,
        _: Request<ControllerUnpublishVolumeRequest>,
    ) -> Reply<ControllerUnpublishVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerUnpublishVolume",
        ))
    }
    async fn get_capacity(
        &self,
        request: Request<GetCapacityRequest>,
    ) -> Reply<GetCapacityResponse> {
        let q = request.into_inner();
        if !q.volume_capabilities.is_empty() {
            capabilities(&q.volume_capabilities)?;
        }
        validate_parameters(&q.parameters.into_iter().collect())?;
        let c = self.rpc("capacity", json!({})).await?;
        Ok(Response::new(GetCapacityResponse {
            available_capacity: c["available_bytes"]
                .as_u64()
                .unwrap_or(0)
                .min(i64::MAX as u64) as i64,
            maximum_volume_size: None,
            minimum_volume_size: None,
        }))
    }
    async fn controller_expand_volume(
        &self,
        request: Request<ControllerExpandVolumeRequest>,
    ) -> Reply<ControllerExpandVolumeResponse> {
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let range = q.capacity_range.ok_or_else(|| invalid("capacity_range"))?;
        if range.required_bytes <= 0
            || (range.limit_bytes > 0 && range.required_bytes > range.limit_bytes)
        {
            return Err(invalid("capacity_range invalid"));
        }
        let mut s = self.state.lock().await;
        let v = s
            .volumes
            .get_mut(&q.volume_id)
            .ok_or_else(|| Status::not_found("volume"))?;
        if range.required_bytes < v.capacity {
            return Err(invalid("volume shrinking is not supported"));
        }
        self.rpc(
            "quota_set",
            json!({"path":v.path,"bytes":range.required_bytes}),
        )
        .await?;
        v.capacity = range.required_bytes;
        self.persist(&s)?;
        Ok(Response::new(ControllerExpandVolumeResponse {
            capacity_bytes: range.required_bytes,
            node_expansion_required: false,
        }))
    }
    async fn controller_get_volume(
        &self,
        _: Request<ControllerGetVolumeRequest>,
    ) -> Reply<ControllerGetVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerGetVolume",
        ))
    }
    async fn controller_modify_volume(
        &self,
        _: Request<ControllerModifyVolumeRequest>,
    ) -> Reply<ControllerModifyVolumeResponse> {
        Err(capabilities::unimplemented_rpc(
            "Controller",
            "ControllerModifyVolume",
        ))
    }
}
impl Driver {
    async fn rollback_stage_mount(
        &self,
        path: &Path,
        driver: &str,
        fuse_child: Option<ChildGuard>,
    ) {
        if driver == "bind" {
            if run_bind_unmount(&SystemExec, path).await.is_err() {
                let _ = force_unmount_dead_mount(path).await;
            }
        } else if driver == "kernel" {
            if Self::command(Command::new(&self.client_binary).arg("unmount").arg(path))
                .await
                .is_err()
            {
                let _ = force_unmount_dead_mount(path).await;
            }
        } else {
            if Self::command(Command::new(&self.client_binary).arg("unmount").arg(path))
                .await
                .is_err()
            {
                let _ = force_unmount_dead_mount(path).await;
            }
            if let Some(child) = fuse_child {
                child.kill_and_reap().await;
            }
            if Self::mount_info(path)
                .ok()
                .flatten()
                .as_deref()
                .map(is_dtfs)
                .unwrap_or(false)
            {
                let _ = force_unmount_dead_mount(path).await;
            }
        }
    }

    /// Stage implementation executed while the caller already holds the
    /// `path:<normalized_staging_target_path>` lock (called by both
    /// `node_stage_volume` and `node_publish_volume` self-heal without
    /// re-acquiring the staging path lock).
    async fn node_stage_volume_locked(&self, q: NodeStageVolumeRequest) -> Result<(), Status> {
        self.reject_if_degraded()?;
        required(&q.volume_id, "volume_id")?;
        let cap = q
            .volume_capability
            .ok_or_else(|| invalid("volume_capability"))?;
        let cap_readonly = is_readonly_capability(&cap);
        let mount_group = extract_mount_group(&cap)?;
        capabilities(&[cap])?;
        let path = Self::mount_path(&q.staging_target_path)?;
        let stage_key = path.to_string_lossy().into_owned();
        let root = q
            .volume_context
            .get("subdir")
            .ok_or_else(|| invalid("subdir missing from volume context"))?;
        let params: BTreeMap<_, _> = q
            .volume_context
            .iter()
            .filter(|(k, _)| k.as_str() != "subdir")
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect();
        validate_parameters(&params)?;
        let expected_root = volume_root_for_params(&q.volume_id, &params)
            .ok_or_else(|| invalid("volume_id is neither vol-<sha256> nor csidata:<id8>"))?;
        if *root != expected_root {
            return Err(invalid("DTFS root does not match volume identity"));
        }
        let driver = params.get("driver").map(String::as_str).unwrap_or("fuse");
        self.require_driver_enabled(driver)?;
        if csidata_id8(&q.volume_id).is_some()
            && !(matches!(driver, "kernel" | "bind") || is_fuse_v2_params(&params))
        {
            return Err(invalid(
                "csidata volumes require driver=kernel, driver=bind, or FUSE v2 (driver=fuse with fuse_engine=v2/data_plane=embedded)",
            ));
        }
        if driver == "kernel" && !self.http_enabled {
            return Err(Status::failed_precondition(
                "kernel driver requires DTFS_ENDPOINT and DTFS_TOKEN_FILE (HTTP control plane); use driver=bind on kernel-only nodes",
            ));
        }
        let bind_plan = if driver == "bind" {
            Some(self.bind_plan(&q.volume_id, root, &params)?)
        } else {
            None
        };
        if driver == "kernel" {
            self.verify_kernel_node().await?;
        }
        if let Some(stage_entry) = Self::mount_entry(&path)? {
            let fs = &stage_entry.fstype;
            if is_dtfs(fs) && is_mount_dead_async(&path).await {
                // Dead FUSE/DTFS mount (ENOTCONN/EIO/ESTALE): lazy-unmount
                // cleanly, clear stale state, and fall through to re-stage.
                eprintln!(
                    "dtfs-csi: NodeStage detected dead {fs} mount at {} for {}; lazy-unmounting and re-staging",
                    path.display(),
                    q.volume_id
                );
                force_unmount_dead_mount(&path).await?;
                let mut s = self.state.lock().await;
                if s.mounts.remove(&stage_key).is_some() {
                    self.persist(&s)?;
                }
            } else {
                let owns = {
                    let s = self.state.lock().await;
                    s.mounts
                        .get(&stage_key)
                        .is_some_and(|m| m.owns_stage(&q.volume_id, root, driver, &params))
                };
                if !matches_driver(driver, fs) {
                    return Err(Status::already_exists(
                        "target mount belongs to a different or unrecorded volume",
                    ));
                }
                if !owns {
                    // Adopt an unrecorded dtfs mount at kubelet's own staging path
                    // for THIS volume: after a kubelet/plugin restart the mount
                    // survives while the fresh process has no record, and kubelet
                    // re-issues NodeStage (gate17 2026-11-20: AlreadyExists
                    // "different or unrecorded volume" blocked every MountDevice).
                    // F-P1-17: Reconstruct `shared_mount_id` and `staged_paths` from
                    // `/proc/self/mountinfo` if this staging mount is backed by a shared mount.
                    let mountinfo_text =
                        std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                    let matched_mid = self.shared_mount_root.as_ref().and_then(|sroot| {
                        find_shared_mount_id_for_stage(sroot, &mountinfo_text, &stage_entry)
                    });
                    let shared_lock = matched_mid
                        .as_ref()
                        .map(|mid| self.op_lock(&format!("shared:{mid}")));
                    let _shared_guard = match shared_lock.as_ref() {
                        Some(lock) => Some(lock.lock().await),
                        None => None,
                    };
                    let mut s = self.state.lock().await;
                    let shared_mount_id = self.shared_mount_root.as_ref().and_then(|sroot| {
                        adopt_shared_mount_for_stage(
                            &mut s,
                            sroot,
                            &self.default_cache_root,
                            &self.state_file,
                            &mountinfo_text,
                            &stage_entry,
                            &stage_key,
                            &q.volume_id,
                        )
                    });
                    s.mounts.insert(
                        stage_key,
                        MountRecord {
                            driver: driver.into(),
                            parameters: params.clone(),
                            volume_id: q.volume_id,
                            source: root.clone(),
                            readonly: false,
                            kind: "stage".into(),
                            shared_mount_id,
                        },
                    );
                    self.persist(&s)?;
                }
                if !cap_readonly {
                    if let Some(gid) = mount_group {
                        apply_mount_group_o1(&path, gid)?;
                    }
                }
                return Ok(());
            }
        }
        if self
            .state
            .lock()
            .await
            .mounts
            .values()
            .filter(|m| m.kind == "stage")
            .count()
            >= 128
        {
            return Err(Status::resource_exhausted("node volume limit"));
        }
        std::fs::create_dir_all(&path).map_err(internal)?;
        let mut fuse_child: Option<ChildGuard> = None;
        let mut shared_mount_id_used: Option<String> = None;
        if let Some(plan) = &bind_plan {
            run_bind_mount(&SystemExec, plan, &path, |target| Self::mount_info(target)).await?;
        } else if self.should_use_shared_mount(driver, &params, &q.volume_id) {
            let shared = self
                .ensure_shared_mount(driver, &params, &stage_key, &q.volume_id)
                .await?;
            let bind_res: Result<(), Status> = async {
                let vol_subdir = PathBuf::from(&shared.host_mountpoint).join(&q.volume_id);
                let root_ino_for_inval = if driver == "kernel" && shared.exclusive {
                    use std::os::unix::fs::MetadataExt;
                    std::fs::metadata(&shared.host_mountpoint)
                        .ok()
                        .map(|m| m.ino())
                } else {
                    None
                };
                // On an exclusive kernel shared mount, the root directory caches its
                // snapshot (`dir_snapped=true`). Before looking up a Controller-created
                // or cloned volume subdir for the first time, invalidate ONLY the root
                // directory inode (`inval_ino <root_ino>`) via `/proc/dtfs-*/coherence`
                // so newly created subdirs appear immediately while leaving every running
                // Pod's child volume dcache, page cache, `nocaps`, and `ovl_absent` intact.
                if let Some(root_ino) = root_ino_for_inval {
                    if let Err(err) = shared_mount::invalidate_kernel_mount_dir_ino(
                        &shared.dev_id,
                        root_ino,
                        false,
                    ) {
                        eprintln!(
                            "dtfs-csi: warn: failed targeted root dir coherence invalidation for {} (dev={}): {err}",
                            shared.mount_id, shared.dev_id
                        );
                    }
                }
                let mut found_dir = false;
                for attempt in 0..100 {
                    if let Ok(meta) = std::fs::symlink_metadata(&vol_subdir) {
                        if meta.is_dir() && !meta.file_type().is_symlink() {
                            found_dir = true;
                            break;
                        }
                    }
                    if attempt == 5 || attempt == 20 {
                        if let Some(root_ino) = root_ino_for_inval {
                            let _ = shared_mount::invalidate_kernel_mount_dir_ino(
                                &shared.dev_id,
                                root_ino,
                                attempt == 20,
                            );
                        }
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                if !found_dir {
                    return Err(Status::failed_precondition(format!(
                        "volume directory {} not visible under shared host mount {}",
                        vol_subdir.display(),
                        shared.host_mountpoint
                    )));
                }
                Self::command(
                    Command::new("mount")
                        .arg("--bind")
                        .arg(&vol_subdir)
                        .arg(&path),
                )
                .await?;
                if !Self::mount_info(&path)?
                    .as_deref()
                    .map(|fs| matches_driver(driver, fs))
                    .unwrap_or(false)
                {
                    let _ = run_bind_unmount(&SystemExec, &path).await;
                    return Err(Status::failed_precondition(format!(
                        "shared {driver} bind mount did not produce expected DTFS mount at {}",
                        path.display()
                    )));
                }
                Ok(())
            }
            .await;
            if let Err(err) = bind_res {
                self.release_shared_stage_reservation(&shared.mount_id, &stage_key)
                    .await;
                return Err(err);
            }
            shared_mount_id_used = Some(shared.mount_id);
        } else {
            let mut cmd = Command::new(&self.client_binary);
            cmd.arg("mount")
                .arg(&path)
                .arg("--root")
                .arg(root)
                .arg("--driver")
                .arg(driver)
                .arg("--endpoint")
                .arg(&self.endpoint)
                .arg("--token-file")
                .arg(&self.token_file);
            // A01 mount contract: forward the requested contract flags; with
            // no contract parameters these lines add nothing, so the default
            // mount argv stays byte-identical.
            let contract = MountContract::parse(&params)?;
            if let Some(value) = contract.fsync_value(driver) {
                cmd.arg("--fsync").arg(value);
            }
            if let Some(value) = contract.exclusive_value(driver) {
                cmd.arg("--exclusive").arg(value);
            }
            if let Some(value) = contract.cache_profile_value(driver) {
                cmd.arg("--cache-profile").arg(value);
            }
            if let Some(value) = params.get("cache_bytes") {
                cmd.arg("--cache-bytes").arg(value);
            }
            if driver == "kernel" {
                let config = self
                    .kernel_mount
                    .as_ref()
                    .ok_or_else(|| Status::failed_precondition("kernel mount config missing"))?;
                cmd.arg("--kernel-server").arg(config.server.to_string());
                if let Some(data_server) = config.data_server {
                    cmd.arg("--kernel-data-server")
                        .arg(data_server.to_string());
                }
                append_kernel_mount_args(&mut cmd, &contract, &params);
            } else {
                append_fuse_transport_args(
                    &mut cmd,
                    &params,
                    &q.volume_id,
                    self.fuse_rpc_endpoint.as_deref(),
                );
            }
            for direction in ["read", "write"] {
                if let Some(rate) = effective_rate(&params, direction)? {
                    cmd.arg(format!("--{direction}-bps")).arg(rate.to_string());
                }
            }
            cmd.stdin(std::process::Stdio::null())
                .stdout(std::process::Stdio::null())
                .stderr(std::process::Stdio::inherit());
            if driver == "kernel" {
                Self::command(&mut cmd).await?;
                if !Self::mount_info(&path)?
                    .as_deref()
                    .map(|fs| matches_driver(driver, fs))
                    .unwrap_or(false)
                {
                    return Err(Status::failed_precondition(
                        "native mount exited without a dtfs mount",
                    ));
                }
            } else {
                let mut child = ChildGuard::new(
                    cmd.spawn().map_err(internal)?,
                    self.degraded.clone(),
                    format!("DTFS FUSE mount helper for {}", path.display()),
                );
                let mut mounted = false;
                for _ in 0..100 {
                    match child.try_wait() {
                        Ok(Some(status)) => {
                            child.mark_exited();
                            return Err(internal(format!("DTFS FUSE mount exited {status}")));
                        }
                        Ok(None) => {}
                        Err(err) => {
                            child.kill_and_reap().await;
                            let _ = force_unmount_dead_mount(&path).await;
                            if let Some(base) = params.get("cache_dir") {
                                cleanup_scoped_fuse_v2_cache_dir(base, &q.volume_id);
                            }
                            return Err(internal(err));
                        }
                    }
                    let mount_fs = match Self::mount_info(&path) {
                        Ok(fs) => fs,
                        Err(err) => {
                            child.kill_and_reap().await;
                            let _ = force_unmount_dead_mount(&path).await;
                            if let Some(base) = params.get("cache_dir") {
                                cleanup_scoped_fuse_v2_cache_dir(base, &q.volume_id);
                            }
                            return Err(err);
                        }
                    };
                    if mount_fs
                        .as_deref()
                        .map(|fs| matches_driver(driver, fs))
                        .unwrap_or(false)
                    {
                        mounted = true;
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
                if !mounted {
                    child.kill_and_reap().await;
                    // If mount(2) raced right before SIGKILL, clean up the leaked mount.
                    if Self::mount_info(&path)
                        .ok()
                        .flatten()
                        .as_deref()
                        .map(is_dtfs)
                        .unwrap_or(false)
                    {
                        eprintln!(
                            "dtfs-csi: cleaning up raced FUSE mount at {} after stage timeout",
                            path.display()
                        );
                        let _ = force_unmount_dead_mount(&path).await;
                    }
                    if let Some(base) = params.get("cache_dir") {
                        cleanup_scoped_fuse_v2_cache_dir(base, &q.volume_id);
                    }
                    return Err(Status::deadline_exceeded(
                        "DTFS FUSE mount did not appear in mountinfo",
                    ));
                }
                fuse_child = Some(child);
            }
        }
        if !cap_readonly {
            if let Some(gid) = mount_group {
                if let Err(err) = apply_mount_group_o1(&path, gid) {
                    let rollback_driver = if shared_mount_id_used.is_some() {
                        "bind"
                    } else {
                        driver
                    };
                    self.rollback_stage_mount(&path, rollback_driver, fuse_child)
                        .await;
                    if let Some(mid) = &shared_mount_id_used {
                        self.release_shared_stage_reservation(mid, &stage_key).await;
                    } else if let Some(base) = params.get("cache_dir") {
                        cleanup_scoped_fuse_v2_cache_dir(base, &q.volume_id);
                    }
                    return Err(err);
                }
            }
        }
        {
            let mut state = self.state.lock().await;
            state.mounts.insert(
                stage_key.clone(),
                MountRecord {
                    driver: driver.into(),
                    parameters: params.clone(),
                    volume_id: q.volume_id.clone(),
                    source: root.clone(),
                    readonly: false,
                    kind: "stage".into(),
                    shared_mount_id: shared_mount_id_used.clone(),
                },
            );
            // Note: for shared mounts, `(stage_key, volume_id)` is already registered in
            // `state.shared_mounts[mid].staged_paths` atomically inside `ensure_shared_mount()`
            // while holding `shared:{mid}` (`F-P0-12`).
            if let Err(err) = self.persist(&state) {
                state.mounts.remove(&stage_key);
                drop(state);
                let rollback_driver = if shared_mount_id_used.is_some() {
                    "bind"
                } else {
                    driver
                };
                self.rollback_stage_mount(&path, rollback_driver, fuse_child)
                    .await;
                if let Some(mid) = &shared_mount_id_used {
                    self.release_shared_stage_reservation(mid, &stage_key).await;
                } else if let Some(base) = params.get("cache_dir") {
                    cleanup_scoped_fuse_v2_cache_dir(base, &q.volume_id);
                }
                return Err(err);
            }
        }
        if let Some(mut child) = fuse_child.take().and_then(ChildGuard::disarm) {
            let mount_label = path.display().to_string();
            let vol_label = q.volume_id;
            tokio::spawn(async move {
                match child.wait().await {
                    Ok(status) if !status.success() => {
                        eprintln!(
                            "dtfs-csi: FUSE mount daemon for volume {vol_label} at {mount_label} exited unexpectedly: {status}"
                        );
                    }
                    Ok(status) => {
                        eprintln!(
                            "dtfs-csi: FUSE mount daemon for volume {vol_label} at {mount_label} exited ({status})"
                        );
                    }
                    Err(err) => {
                        eprintln!(
                            "dtfs-csi: failed waiting on FUSE mount daemon for volume {vol_label} at {mount_label}: {err}"
                        );
                    }
                }
            });
        }
        Ok(())
    }

    async fn node_get_volume_stats_with_async<F, S, Fut>(
        &self,
        q: &NodeGetVolumeStatsRequest,
        mount_probe: F,
        statvfs_probe: S,
    ) -> Result<NodeGetVolumeStatsResponse, Status>
    where
        F: Fn(&Path) -> Result<Option<String>, Status>,
        S: FnOnce(PathBuf) -> Fut,
        Fut: std::future::Future<Output = Result<libc::statvfs, Status>>,
    {
        required(&q.volume_id, "volume_id")?;
        // An omitted path is INVALID_ARGUMENT before any lookup (csi-test v5
        // "should fail when no volume path is provided").
        if q.volume_path.is_empty() {
            return Err(invalid("volume_path is required"));
        }
        // csi-test v5.6.0 sends a relative path with a nonexistent volume and
        // expects NOT_FOUND for both stats specs; resolve the mount path before
        // returning invalid so an unresolvable path reports NOT_FOUND.
        let path = match Self::mount_path(&q.volume_path) {
            Ok(path) => path,
            Err(_) => return Err(Status::not_found("DTFS mount not found")),
        };
        let path_key = path.to_string_lossy().into_owned();
        let (known_in_state, mount_record) = {
            let state = self.state.lock().await;
            let known = state.volumes.contains_key(&q.volume_id)
                || state.mounts.values().any(|m| m.volume_id == q.volume_id);
            let record = state.mounts.get(&path_key).cloned();
            (known, record)
        };
        let is_live_dtfs = mount_probe(&path)?
            .as_deref()
            .map(is_dtfs)
            .unwrap_or(false);
        if !is_live_dtfs {
            return Err(Status::not_found(if known_in_state {
                "DTFS mount not found"
            } else {
                "volume"
            }));
        }
        // On split Controller+Node K8s clusters, `state.volumes` is empty on
        // the Node DaemonSet. Authorize via `state.mounts` when present, or
        // allow a live `dtfs`/`fuse.dtfs` mount with a valid DTFS volume_id
        // handle after a node plugin restart.
        if let Some(record) = mount_record {
            if record.volume_id != q.volume_id {
                return Err(Status::failed_precondition(
                    "volume stats path is not owned by this volume",
                ));
            }
        } else if !known_in_state && volume_root(&q.volume_id).is_none() {
            return Err(Status::not_found("volume"));
        }
        let s = statvfs_probe(path).await?;
        Ok(NodeGetVolumeStatsResponse {
            usage: statvfs_volume_usage(&s),
            volume_condition: None,
        })
    }

    #[cfg(test)]
    async fn node_get_volume_stats_with<F, S>(
        &self,
        q: &NodeGetVolumeStatsRequest,
        mount_probe: F,
        statvfs_probe: S,
    ) -> Result<NodeGetVolumeStatsResponse, Status>
    where
        F: Fn(&Path) -> Result<Option<String>, Status>,
        S: Fn(&Path) -> Result<libc::statvfs, Status>,
    {
        self.node_get_volume_stats_with_async(q, mount_probe, |p| async move { statvfs_probe(&p) })
            .await
    }
}

#[tonic::async_trait]
impl node_server::Node for Driver {
    async fn node_stage_volume(
        &self,
        request: Request<NodeStageVolumeRequest>,
    ) -> Reply<NodeStageVolumeResponse> {
        self.reject_if_degraded()?;
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let driver = q
            .volume_context
            .get("driver")
            .map(String::as_str)
            .unwrap_or("fuse");
        if driver == "fuse"
            && !self.is_driver_locally_enabled("fuse")
            && self.fuse_delegate_socket.is_some()
        {
            let mut client = self.fuse_delegate_client().await?;
            return client.node_stage_volume(Request::new(q)).await;
        }
        let cap = q
            .volume_capability
            .clone()
            .ok_or_else(|| invalid("volume_capability"))?;
        let _ = extract_mount_group(&cap)?;
        capabilities(&[cap])?;
        let path = Self::mount_path(&q.staging_target_path)?;
        let stage_key = path.to_string_lossy().into_owned();
        // H6: per-path lock on the normalized staging path; a Spot attestation
        // or mount on one staging path no longer serializes every other volume.
        let path_key = self.op_lock(&format!("path:{stage_key}"));
        let _guard = path_key.lock().await;
        self.node_stage_volume_locked(q).await?;
        Ok(Response::new(NodeStageVolumeResponse {}))
    }

    async fn node_unstage_volume(
        &self,
        request: Request<NodeUnstageVolumeRequest>,
    ) -> Reply<NodeUnstageVolumeResponse> {
        self.reject_if_degraded()?;
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let path = Self::mount_path(&q.staging_target_path)?;
        let stage_key = path.to_string_lossy().into_owned();
        if !self.is_driver_locally_enabled("fuse") && self.fuse_delegate_socket.is_some() {
            let live_fs = Self::mount_info(&path)?;
            let owned_locally = {
                let state = self.state.lock().await;
                state.mounts.contains_key(&stage_key)
            };
            if live_fs.as_deref() == Some("fuse.dtfs") || (!owned_locally && live_fs.is_none()) {
                let mut client = self.fuse_delegate_client().await?;
                return client.node_unstage_volume(Request::new(q)).await;
            }
        }
        // H6: per-path lock; the registry mutex only covers memory checks and
        // is never held across the unmount subprocess.
        let path_key = self.op_lock(&format!("path:{stage_key}"));
        let _guard = path_key.lock().await;
        {
            let state = self.state.lock().await;
            if state
                .mounts
                .values()
                .any(|m| m.kind == "publish" && m.source == stage_key)
            {
                return Err(Status::failed_precondition(
                    "volume still has published bind mounts",
                ));
            }
        }
        let record = {
            let state = self.state.lock().await;
            state.mounts.get(&stage_key).cloned()
        };
        let mut shared_to_check = record.as_ref().and_then(|r| r.shared_mount_id.clone());
        if shared_to_check.is_none() {
            let state = self.state.lock().await;
            shared_to_check = state
                .shared_mounts
                .iter()
                .find_map(|(mid, rec)| rec.staged_paths.contains_key(&stage_key).then(|| mid.clone()));
        }
        if let Some(stage_entry) = Self::mount_entry(&path)? {
            let fs = &stage_entry.fstype;
            if !is_dtfs(fs) {
                return Err(Status::failed_precondition(
                    "refusing to unmount foreign filesystem",
                ));
            }
            if let Some(ref m) = record {
                let owns = m.volume_id == q.volume_id
                    && m.kind == "stage"
                    && matches_driver(&m.driver, fs);
                if !owns {
                    return Err(Status::failed_precondition(
                        "refusing to unmount foreign or unrecorded filesystem",
                    ));
                }
            } else {
                // Plugin restart recovery: state.mounts lost the stage record,
                // while kubelet's staging mount (live or ENOTCONN dead) still
                // exists. Never touch protected administrator bind bases.
                if self.is_protected_bind_base(&stage_key) {
                    return Err(Status::failed_precondition(
                        "refusing to unmount protected host bind base",
                    ));
                }
                if shared_to_check.is_none() {
                    if let Some(ref sroot) = self.shared_mount_root {
                        let mountinfo_text =
                            std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                        shared_to_check =
                            find_shared_mount_id_for_stage(sroot, &mountinfo_text, &stage_entry);
                    }
                }
                eprintln!(
                    "dtfs-csi: adopting unrecorded {fs} stage mount at {} for NodeUnstage of {}",
                    path.display(),
                    q.volume_id
                );
            }
            let is_bind = shared_to_check.is_some()
                || record
                    .as_ref()
                    .is_some_and(|r| r.driver == "bind" || r.shared_mount_id.is_some());
            self.unmount_staged_path(&path, fs, is_bind).await?;
        }
        if let Some(mid) = &shared_to_check {
            // F-P0-12: Serialize `staged_paths` mutation AND potential shared-mount teardown
            // under `shared:{mid}` while holding `path:{stage_key}` (strict lock hierarchy
            // `path:* -> shared:* -> self.state`).
            let shared_lock = self.op_lock(&format!("shared:{mid}"));
            let _shared_guard = shared_lock.lock().await;
            {
                let mut state = self.state.lock().await;
                if !state.shared_mounts.contains_key(mid) {
                    if let Some(ref sroot) = self.shared_mount_root {
                        let mountinfo_text =
                            std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                        reconcile_shared_mounts_from_mountinfo_text(
                            &mut state,
                            sroot,
                            &self.default_cache_root,
                            &self.state_file,
                            &mountinfo_text,
                        );
                    }
                }
                state.mounts.remove(&stage_key);
                if let Some(shared_rec) = state.shared_mounts.get_mut(mid) {
                    shared_rec.staged_paths.remove(&stage_key);
                    shared_mount::write_mount_descriptor(&self.state_file, shared_rec);
                }
                self.persist(&state)?;
            }
            self.maybe_teardown_shared_mount_locked(mid).await;
        } else {
            {
                let mut state = self.state.lock().await;
                state.mounts.remove(&stage_key);
                self.persist(&state)?;
            }
            if let Some(base) = record
                .as_ref()
                .and_then(|r| r.parameters.get("cache_dir"))
            {
                cleanup_scoped_fuse_v2_cache_dir(base, &q.volume_id);
            }
        }
        Ok(Response::new(NodeUnstageVolumeResponse {}))
    }

    async fn node_publish_volume(
        &self,
        request: Request<NodePublishVolumeRequest>,
    ) -> Reply<NodePublishVolumeResponse> {
        self.reject_if_degraded()?;
        let mut q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        if !self.is_driver_locally_enabled("fuse") && self.fuse_delegate_socket.is_some() {
            let req_driver = q
                .volume_context
                .get("driver")
                .map(String::as_str)
                .unwrap_or("fuse");
            let stage_is_fuse = Self::mount_path(&q.staging_target_path)
                .ok()
                .and_then(|p| Self::mount_info(&p).ok().flatten())
                .as_deref()
                == Some("fuse.dtfs");
            if stage_is_fuse || req_driver == "fuse" {
                let mut client = self.fuse_delegate_client().await?;
                return client.node_publish_volume(Request::new(q)).await;
            }
        }
        // clone, not take(): the self-heal below re-uses the capability in a
        // synthesized NodeStage request (gate15 2026-11-20: take() left the
        // field None and every self-heal failed with 'volume_capability').
        let cap = q
            .volume_capability
            .clone()
            .ok_or_else(|| invalid("volume_capability"))?;
        if is_readonly_capability(&cap) {
            q.readonly = true;
        }
        let mount_group = extract_mount_group(&cap)?;
        capabilities(&[cap])?;
        let stage = Self::mount_path(&q.staging_target_path)?;
        let target = Self::mount_path(&q.target_path)?;
        let stage_key = stage.to_string_lossy().into_owned();
        let target_key = target.to_string_lossy().into_owned();
        // Acquire both `path:<stage>` and `path:<target>` in deterministic
        // sorted order (deduped when equal) so concurrent NodeUnstage cannot
        // unmount `stage` before `mount --bind` and same-path calls cannot
        // self-deadlock.
        let _locks = self.acquire_two_path_locks(&stage_key, &target_key).await;

        // Detect and clear dead (ENOTCONN/EIO/ESTALE) DTFS stage/target mounts
        // before publishing so CI pods never inherit a disconnected FUSE mount.
        if let Some(entry) = Self::mount_entry(&stage)? {
            if is_dtfs(&entry.fstype) && is_mount_dead_async(&stage).await {
                eprintln!(
                    "dtfs-csi: NodePublish detected dead {} stage mount at {} for {}; lazy-unmounting to self-heal",
                    entry.fstype,
                    stage.display(),
                    q.volume_id
                );
                if Self::mount_info(&target)?
                    .as_deref()
                    .map(is_dtfs)
                    .unwrap_or(false)
                    && is_mount_dead_async(&target).await
                {
                    let _ = force_unmount_dead_mount(&target).await;
                }
                force_unmount_dead_mount(&stage).await?;
                let mut state = self.state.lock().await;
                state.mounts.remove(&stage_key);
                state.mounts.remove(&target_key);
                self.persist(&state)?;
            }
        }
        if !Self::mount_info(&stage)?
            .as_deref()
            .map(is_dtfs)
            .unwrap_or(false)
        {
            // Self-heal after a plugin restart or dead-mount cleanup: re-stage
            // in-place while already holding the staging path lock.
            let stage_req = NodeStageVolumeRequest {
                volume_id: q.volume_id.clone(),
                staging_target_path: stage_key.clone(),
                volume_capability: q.volume_capability.clone(),
                volume_context: q.volume_context.clone(),
                ..Default::default()
            };
            self.node_stage_volume_locked(stage_req).await?;
            if !Self::mount_info(&stage)?
                .as_deref()
                .map(is_dtfs)
                .unwrap_or(false)
                || is_mount_dead_async(&stage).await
            {
                return Err(Status::failed_precondition("volume is not staged"));
            }
        }
        let stage_entry = Self::mount_entry(&stage)?
            .filter(|e| is_dtfs(&e.fstype))
            .ok_or_else(|| Status::failed_precondition("volume is not staged"))?;
        let stage_record = {
            let existing = {
                let state = self.state.lock().await;
                state.mounts.get(&stage_key).cloned()
            };
            match existing {
                Some(rec) => rec,
                None => {
                    // CSI plugin restart adoption: stage mount survived while
                    // state.mounts was lost. Reconstruct and persist the stage
                    // record instead of failing with "staging record missing".
                    let params: BTreeMap<_, _> = q
                        .volume_context
                        .iter()
                        .filter(|(k, _)| k.as_str() != "subdir")
                        .map(|(k, v)| (k.clone(), v.clone()))
                        .collect();
                    if !params.is_empty() {
                        validate_parameters(&params)?;
                    }
                    let driver = params
                        .get("driver")
                        .map(String::as_str)
                        .unwrap_or(if stage_entry.fstype == "fuse.dtfs" {
                            "fuse"
                        } else {
                            "kernel"
                        });
                    if !matches_driver(driver, &stage_entry.fstype) {
                        return Err(Status::failed_precondition(
                            "staging record does not match volume or filesystem driver",
                        ));
                    }
                    let source = q
                        .volume_context
                        .get("subdir")
                        .cloned()
                        .or_else(|| volume_root(&q.volume_id))
                        .unwrap_or_default();
                    let mountinfo_text =
                        std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default();
                    eprintln!(
                        "dtfs-csi: adopting unrecorded {} stage mount at {} during NodePublish of {}",
                        stage_entry.fstype,
                        stage.display(),
                        q.volume_id
                    );
                    let matched_mid = self.shared_mount_root.as_ref().and_then(|sroot| {
                        find_shared_mount_id_for_stage(sroot, &mountinfo_text, &stage_entry)
                    });
                    let shared_lock = matched_mid
                        .as_ref()
                        .map(|mid| self.op_lock(&format!("shared:{mid}")));
                    let _shared_guard = match shared_lock.as_ref() {
                        Some(lock) => Some(lock.lock().await),
                        None => None,
                    };
                    let mut state = self.state.lock().await;
                    let shared_mount_id = self.shared_mount_root.as_ref().and_then(|sroot| {
                        adopt_shared_mount_for_stage(
                            &mut state,
                            sroot,
                            &self.default_cache_root,
                            &self.state_file,
                            &mountinfo_text,
                            &stage_entry,
                            &stage_key,
                            &q.volume_id,
                        )
                    });
                    let adopted = MountRecord {
                        driver: driver.to_owned(),
                        parameters: params,
                        volume_id: q.volume_id.clone(),
                        source,
                        readonly: false,
                        kind: "stage".into(),
                        shared_mount_id,
                    };
                    state.mounts.insert(stage_key.clone(), adopted.clone());
                    self.persist(&state)?;
                    adopted
                }
            }
        };
        if stage_record.volume_id != q.volume_id
            || stage_record.kind != "stage"
            || !matches_driver(&stage_record.driver, &stage_entry.fstype)
        {
            return Err(Status::failed_precondition(
                "staging record does not match volume or filesystem driver",
            ));
        }
        if stage_record.driver == "kernel" {
            self.verify_kernel_node().await?;
        }
        if let Some(target_entry) = Self::mount_entry(&target)? {
            if is_dtfs(&target_entry.fstype) && is_mount_dead_async(&target).await {
                eprintln!(
                    "dtfs-csi: NodePublish detected dead {} target mount at {} for {}; lazy-unmounting and re-binding",
                    target_entry.fstype,
                    target.display(),
                    q.volume_id
                );
                force_unmount_dead_mount(&target).await?;
                let mut state = self.state.lock().await;
                if state.mounts.remove(&target_key).is_some() {
                    self.persist(&state)?;
                }
            } else {
                let record = {
                    let state = self.state.lock().await;
                    state.mounts.get(&target_key).cloned()
                };
                if !is_dtfs(&target_entry.fstype) {
                    return Err(Status::already_exists(
                        "different volume or readonly mode at publish path",
                    ));
                }
                if let Some(m) = record {
                    let owns = m.volume_id == q.volume_id
                        && m.source == stage_key
                        && m.readonly == q.readonly
                        && m.kind == "publish"
                        && m.driver == stage_record.driver
                        && matches_driver(&m.driver, &target_entry.fstype);
                    if !owns {
                        return Err(Status::already_exists(
                            "different volume or readonly mode at publish path",
                        ));
                    }
                } else {
                    // Plugin restart adoption: if `target` is already a bind
                    // mount of the exact same staged DTFS superblock+root, adopt
                    // it idempotently instead of returning AlreadyExists.
                    let same_mount = target_entry.dev_id == stage_entry.dev_id
                        && target_entry.fs_root == stage_entry.fs_root
                        && matches_driver(&stage_record.driver, &target_entry.fstype);
                    if !same_mount || (!q.readonly && target_entry.readonly) {
                        return Err(Status::already_exists(
                            "different volume or readonly mode at publish path",
                        ));
                    }
                    if q.readonly && !target_entry.readonly {
                        Self::command(Command::new("umount").arg(&target)).await?;
                        bind_mount_readonly(&stage, &target).await?;
                    }
                    eprintln!(
                        "dtfs-csi: adopting unrecorded {} publish bind mount at {} for {}",
                        target_entry.fstype,
                        target.display(),
                        q.volume_id
                    );
                    let mut state = self.state.lock().await;
                    state.mounts.insert(
                        target_key.clone(),
                        MountRecord {
                            driver: stage_record.driver.clone(),
                            parameters: stage_record.parameters.clone(),
                            volume_id: q.volume_id.clone(),
                            source: stage_key.clone(),
                            readonly: q.readonly,
                            kind: "publish".into(),
                            shared_mount_id: None,
                        },
                    );
                    self.persist(&state)?;
                }
                if !q.readonly {
                    if let Some(gid) = mount_group {
                        apply_mount_group_o1(&target, gid)?;
                    }
                }
                return Ok(Response::new(NodePublishVolumeResponse {}));
            }
        }
        {
            let state = self.state.lock().await;
            if state.mounts.len() >= 1024 {
                return Err(Status::resource_exhausted("node mount target limit"));
            }
        }
        std::fs::create_dir_all(&target).map_err(internal)?;
        if q.readonly {
            bind_mount_readonly(&stage, &target).await?;
        } else {
            Self::command(Command::new("mount").arg("--bind").arg(&stage).arg(&target)).await?;
            if let Some(gid) = mount_group {
                if let Err(e) = apply_mount_group_o1(&target, gid) {
                    let _ = Self::command(Command::new("umount").arg(&target)).await;
                    return Err(e);
                }
            }
        }
        let mut state = self.state.lock().await;
        state.mounts.insert(
            target_key.clone(),
            MountRecord {
                driver: stage_record.driver,
                parameters: stage_record.parameters,
                volume_id: q.volume_id,
                source: stage_key,
                readonly: q.readonly,
                kind: "publish".into(),
                shared_mount_id: None,
            },
        );
        if let Err(e) = self.persist(&state) {
            state.mounts.remove(&target_key);
            drop(state);
            let _ = Self::command(Command::new("umount").arg(&target)).await;
            return Err(e);
        }
        Ok(Response::new(NodePublishVolumeResponse {}))
    }

    async fn node_unpublish_volume(
        &self,
        request: Request<NodeUnpublishVolumeRequest>,
    ) -> Reply<NodeUnpublishVolumeResponse> {
        self.reject_if_degraded()?;
        let q = request.into_inner();
        required(&q.volume_id, "volume_id")?;
        let path = Self::mount_path(&q.target_path)?;
        let target_key = path.to_string_lossy().into_owned();
        if !self.is_driver_locally_enabled("fuse") && self.fuse_delegate_socket.is_some() {
            let live_fs = Self::mount_info(&path)?;
            let owned_locally = {
                let state = self.state.lock().await;
                state.mounts.contains_key(&target_key)
            };
            if live_fs.as_deref() == Some("fuse.dtfs") || (!owned_locally && live_fs.is_none()) {
                let mut client = self.fuse_delegate_client().await?;
                return client.node_unpublish_volume(Request::new(q)).await;
            }
        }
        // H6: per-path lock; unmount runs without the registry mutex.
        let path_key = self.op_lock(&format!("path:{target_key}"));
        let _guard = path_key.lock().await;
        if let Some(fs) = Self::mount_info(&path)? {
            if !is_dtfs(&fs) {
                return Err(Status::failed_precondition(
                    "refusing to unmount foreign filesystem",
                ));
            }
            let record = {
                let state = self.state.lock().await;
                state.mounts.get(&target_key).cloned()
            };
            if let Some(ref m) = record {
                let owns = m.volume_id == q.volume_id
                    && m.kind == "publish"
                    && matches_driver(&m.driver, &fs);
                if !owns {
                    return Err(Status::failed_precondition(
                        "refusing to unmount foreign or unrecorded filesystem",
                    ));
                }
            } else {
                // Plugin restart recovery: state.mounts lost the publish record,
                // while kubelet's bind mount (live or ENOTCONN dead) still exists.
                if self.is_protected_bind_base(&target_key) {
                    return Err(Status::failed_precondition(
                        "refusing to unmount protected host bind base",
                    ));
                }
                eprintln!(
                    "dtfs-csi: adopting unrecorded {fs} publish mount at {} for NodeUnpublish of {}",
                    path.display(),
                    q.volume_id
                );
            }
            Self::unmount_published_path(&path).await?;
        }
        let mut state = self.state.lock().await;
        state.mounts.remove(&target_key);
        self.persist(&state)?;
        drop(state);
        // csi-sanity v5 "should remove target path": once unpublished, the
        // target directory must be gone (the CO re-creates it on the next
        // publish). rmdir only — never recursively delete a path that still
        // holds data; a non-empty or absent directory is left as-is.
        match std::fs::remove_dir(&path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {}
        }
        Ok(Response::new(NodeUnpublishVolumeResponse {}))
    }

    async fn node_get_volume_stats(
        &self,
        request: Request<NodeGetVolumeStatsRequest>,
    ) -> Reply<NodeGetVolumeStatsResponse> {
        let q = request.into_inner();
        if !self.is_driver_locally_enabled("fuse") && self.fuse_delegate_socket.is_some() {
            if let Ok(path) = Self::mount_path(&q.volume_path) {
                if Self::mount_info(&path)?.as_deref() == Some("fuse.dtfs") {
                    let mut client = self.fuse_delegate_client().await?;
                    return client.node_get_volume_stats(Request::new(q)).await;
                }
            }
        }
        let resp = self
            .node_get_volume_stats_with_async(&q, Self::mount_info, |p| async move {
                statvfs_path_async(&p).await
            })
            .await?;
        Ok(Response::new(resp))
    }
    async fn node_expand_volume(
        &self,
        _: Request<NodeExpandVolumeRequest>,
    ) -> Reply<NodeExpandVolumeResponse> {
        Err(capabilities::unimplemented_rpc("Node", "NodeExpandVolume"))
    }
    async fn node_get_capabilities(
        &self,
        _: Request<NodeGetCapabilitiesRequest>,
    ) -> Reply<NodeGetCapabilitiesResponse> {
        // Shared with `--print-capabilities` (B11-C4 ledger).
        Ok(Response::new(NodeGetCapabilitiesResponse {
            capabilities: capabilities::NODE_RPC_CAPABILITIES
                .iter()
                .map(|t| NodeServiceCapability {
                    r#type: Some(node_service_capability::Type::Rpc(
                        node_service_capability::Rpc { r#type: *t },
                    )),
                })
                .collect(),
        }))
    }
    async fn node_get_info(&self, _: Request<NodeGetInfoRequest>) -> Reply<NodeGetInfoResponse> {
        Ok(Response::new(NodeGetInfoResponse {
            node_id: self.node_id.clone(),
            max_volumes_per_node: 128,
            accessible_topology: None,
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ids_are_stable_and_namespace_separated() {
        assert_eq!(id("vol", "x"), id("vol", "x"));
        assert_ne!(id("vol", "x"), id("snap", "x"));
        assert!(!id("vol", "../../etc").contains('/'));
    }
    #[test]
    fn mount_paths_reject_traversal() {
        for p in ["/", "relative", "/var/../etc"] {
            assert!(Driver::mount_path(p).is_err());
        }
        assert!(Driver::mount_path("/var/lib/kubelet/volumes/test").is_ok());
    }
    #[test]
    fn decode_mount_escapes() {
        assert_eq!(decode_mount(r"/a\040b\134c"), "/a b\\c");
    }
    #[test]
    fn statvfs_usage_is_per_path_when_the_mount_is_path_scoped() {
        // The kernel's statfs answers from the queried dentry under
        // statfs_usage=path (prd/csi-per-pv-df.md), so two sibling PV bind
        // mounts of one DTFS mount hand NodeGetVolumeStats different
        // statvfs snapshots.  The driver reports them verbatim: identical
        // total (K-08 1024 TiB) and different used.  A live two-PV check
        // needs a real DTFS mount and lives in tests/kernel/vm-srv; this
        // unit test pins the mapping for synthetic PV snapshots.
        let mut pv_a: libc::statvfs = unsafe { std::mem::zeroed() };
        pv_a.f_bsize = 4096;
        pv_a.f_frsize = 4096;
        pv_a.f_blocks = 1 << 38; // 2^38 * 4 KiB = 2^50 bytes = 1024 TiB
        pv_a.f_bfree = (1 << 38) - 256; // 256 blocks written in PV A
        pv_a.f_bavail = pv_a.f_bfree;
        pv_a.f_files = 1 << 48;
        pv_a.f_ffree = (1 << 48) - 3;
        pv_a.f_favail = pv_a.f_ffree;
        let mut pv_b = unsafe { std::mem::zeroed::<libc::statvfs>() };
        pv_b.f_bsize = 4096;
        pv_b.f_frsize = 4096;
        pv_b.f_blocks = 1 << 38;
        pv_b.f_bfree = 1 << 38; // nothing written in PV B
        pv_b.f_bavail = pv_b.f_bfree;
        pv_b.f_files = 1 << 48;
        pv_b.f_ffree = 1 << 48;
        pv_b.f_favail = pv_b.f_ffree;

        let a = statvfs_volume_usage(&pv_a);
        let b = statvfs_volume_usage(&pv_b);
        assert_eq!(a[0].total, 1 << 50);
        assert_eq!(b[0].total, 1 << 50);
        assert_eq!(a[0].used, 256 * 4096);
        assert_eq!(b[0].used, 0);
        assert_eq!(a[0].unit, 1);
        assert_eq!(a[1].used, 3);
        assert_eq!(b[1].used, 0);
        assert_eq!(a[1].total, 1 << 48);
    }
    #[test]
    fn statvfs_usage_saturates_instead_of_overflowing() {
        let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
        s.f_frsize = u64::MAX / 2;
        s.f_blocks = 4;
        s.f_bfree = 0;
        s.f_bavail = 4;
        let usage = statvfs_volume_usage(&s);
        assert_eq!(usage[0].total, i64::MAX);
        assert_eq!(usage[0].used, i64::MAX);
        assert_eq!(usage[0].available, i64::MAX);
    }
    #[test]
    fn parameters_fail_closed() {
        assert!(validate_parameters(&BTreeMap::from([("driver".into(), "kernel".into())])).is_ok());
        assert!(
            validate_parameters(&BTreeMap::from([("read_percent".into(), "50".into())])).is_err()
        );
        assert!(validate_parameters(&BTreeMap::from([("read_bps".into(), "-1".into())])).is_err());
    }
    #[test]
    fn fuse_transport_parameters_are_allowlisted_and_bounded() {
        for transport in ["raw-http", "raw-batch-http", "raw-rw-batch-http"] {
            let mut params = BTreeMap::from([("data_transport".into(), transport.into())]);
            assert!(validate_parameters(&params).is_ok());
            params.insert("driver".into(), "fuse".into());
            for inflight in ["1", "64"] {
                params.insert("max_inflight".into(), inflight.into());
                assert!(validate_parameters(&params).is_ok());
            }
        }
        for (key, value) in [
            ("data_transport", "json"),
            ("data_transport", "peer-page-write-rw-batch-http"),
            ("max_inflight", "0"),
            ("max_inflight", "65"),
            ("max_inflight", "-1"),
            ("max_inflight", "invalid"),
            ("endpoint", "http://example.test"),
        ] {
            let params = BTreeMap::from([(key.into(), value.into())]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{key}={value}"
            );
        }
        for (key, value) in [("data_transport", "raw-http"), ("max_inflight", "1")] {
            let params = BTreeMap::from([
                ("driver".into(), "kernel".into()),
                (key.into(), value.into()),
            ]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument
            );
        }
    }
    #[test]
    fn fuse_transport_mount_argv_preserves_defaults_and_exact_options() {
        let mut cmd = Command::new("dtfs");
        cmd.arg("mount");
        append_fuse_transport_args(&mut cmd, &BTreeMap::new(), "vol-test", None);
        assert!(cmd
            .as_std()
            .get_args()
            .eq(["mount", "--allow-other", "true"]));

        let mut cmd2 = Command::new("dtfs");
        cmd2.arg("mount");
        let params = BTreeMap::from([
            ("data_transport".into(), "raw-rw-batch-http".into()),
            ("max_inflight".into(), "64".into()),
            ("allow_other".into(), "false".into()),
        ]);
        append_fuse_transport_args(&mut cmd2, &params, "vol-test", None);
        assert!(cmd2.as_std().get_args().eq([
            "mount",
            "--data-transport",
            "raw-rw-batch-http",
            "--max-inflight",
            "64",
            "--allow-other",
            "false",
        ]));
    }
    // ---- A01 mount-contract parameter plumbing (QA-001 A01) --------------

    fn contract_args(contract: &MountContract, driver: &str) -> Vec<String> {
        let mut args = Vec::new();
        if let Some(value) = contract.fsync_value(driver) {
            args.extend(["--fsync".to_string(), value.to_string()]);
        }
        if let Some(value) = contract.exclusive_value(driver) {
            args.extend(["--exclusive".to_string(), value.to_string()]);
        }
        if let Some(value) = contract.cache_profile_value(driver) {
            args.extend(["--cache-profile".to_string(), value.to_string()]);
        }
        args
    }

    fn contract(params: &[(&str, &str)]) -> Result<MountContract, Status> {
        let params: BTreeMap<String, String> = params
            .iter()
            .map(|(key, value)| (key.to_string(), value.to_string()))
            .collect();
        validate_parameters(&params)?;
        MountContract::parse(&params)
    }

    #[test]
    fn contract_parameters_are_accepted_in_plain_and_namespaced_spellings() {
        // Kernel cache-first: fsync=memory + the exclusive claim. The A01
        // probe derives cache_profile=kernel-local-first from exactly the
        // mountinfo options these argv flags make dtfs_show_options echo.
        let c = contract(&[
            ("driver", "kernel"),
            ("fsync", "memory"),
            ("exclusive", "true"),
            ("cache_profile", "memory-first"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "kernel"),
            ["--fsync", "memory", "--exclusive", "true"]
        );
        // The same contract through the namespaced aliases, and memory-first
        // deriving the fsync/claim pair when it is not spelled out.
        let c = contract(&[
            ("driver", "kernel"),
            ("dtfs.io/cache-profile", "memory-first"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "kernel"),
            ["--fsync", "memory", "--exclusive", "true"]
        );
        let c = contract(&[
            ("driver", "kernel"),
            ("dtfs.io/fsync", "durable"),
            ("dtfs.io/exclusive", "false"),
            ("cache-profile", "compat"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "kernel"),
            ["--fsync", "durable", "--exclusive", "false"]
        );
        // FUSE profiles pass through as --cache-profile; fsync=durable is the
        // FUSE default and needs no flag (the CLI rejects --fsync on FUSE).
        let c = contract(&[
            ("driver", "fuse"),
            ("cache_profile", "isolated-writeback"),
            ("exclusive", "true"),
            ("fsync", "durable"),
        ])
        .unwrap();
        assert_eq!(
            contract_args(&c, "fuse"),
            [
                "--exclusive",
                "true",
                "--cache-profile",
                "isolated-writeback"
            ]
        );
        for profile in ["compat", "isolated-cache"] {
            let c = contract(&[("driver", "fuse"), ("cache_profile", profile)]).unwrap();
            assert_eq!(contract_args(&c, "fuse"), ["--cache-profile", profile]);
        }
    }

    #[test]
    fn contract_defaults_leave_the_mount_argv_untouched() {
        assert!(validate_parameters(&BTreeMap::new()).is_ok());
        let c = MountContract::parse(&BTreeMap::new()).unwrap();
        for driver in ["fuse", "kernel", "bind"] {
            assert!(contract_args(&c, driver).is_empty(), "{driver}");
        }
    }

    #[test]
    fn kernel_contract_argv_matches_the_a01_mountinfo_tuple() {
        // a01_probe.py:extract_contract reads mountinfo `fsync=memory`
        // (absent => durable), `exclusive=1` (absent => shared) and derives
        // cache_profile=kernel-local-first only when both are set. A kernel
        // memory-first volume must therefore stage with exactly these flags.
        let c = contract(&[("driver", "kernel"), ("cache_profile", "memory-first")]).unwrap();
        assert_eq!(c.fsync_value("kernel"), Some("memory"));
        assert_eq!(c.exclusive_value("kernel"), Some("true"));
        assert_eq!(c.cache_profile_value("kernel"), None);
        // A default kernel mount flags nothing and stays durable+shared
        // (kernel-page-cache), the pre-contract behavior.
        let default = MountContract::default();
        assert_eq!(default.fsync_value("kernel"), None);
        assert_eq!(default.exclusive_value("kernel"), None);
        assert_eq!(default.cache_profile_value("kernel"), None);
    }

    #[test]
    fn contract_parameters_fail_closed() {
        let cases: Vec<(Vec<(&str, &str)>, &str)> = vec![
            (vec![("fsync", "yes")], "fsync must be durable or memory"),
            (
                vec![("exclusive", "maybe")],
                "exclusive must be true or false",
            ),
            (
                vec![("cache_profile", "writeback")],
                "cache_profile must be compat",
            ),
            (
                vec![("dtfs.io/cache-profile", "writeback")],
                "cache_profile must be compat",
            ),
            (
                vec![("fsync", "memory"), ("dtfs.io/fsync", "memory")],
                "duplicate mount-contract parameter",
            ),
            (
                vec![
                    ("driver", "kernel"),
                    ("cache_profile", "isolated-writeback"),
                ],
                "requires driver=fuse",
            ),
            (
                vec![("driver", "fuse"), ("cache_profile", "memory-first")],
                "requires driver=kernel",
            ),
            (
                vec![("driver", "fuse"), ("fsync", "memory")],
                "kernel-only mode",
            ),
            (
                vec![("driver", "fuse"), ("exclusive", "true")],
                "requires cache_profile=isolated-writeback",
            ),
            (
                vec![
                    ("driver", "kernel"),
                    ("cache_profile", "memory-first"),
                    ("fsync", "durable"),
                ],
                "requires fsync=memory",
            ),
            (
                vec![
                    ("driver", "kernel"),
                    ("cache_profile", "memory-first"),
                    ("exclusive", "false"),
                ],
                "requires exclusive=true",
            ),
            (
                vec![("driver", "bind"), ("exclusive", "true")],
                "cannot express",
            ),
        ];
        for (params, needle) in cases {
            let params: BTreeMap<String, String> = params
                .iter()
                .map(|(key, value)| (key.to_string(), value.to_string()))
                .collect();
            let error = validate_parameters(&params).unwrap_err();
            assert_eq!(error.code(), tonic::Code::InvalidArgument, "{params:?}");
            assert!(
                error.message().contains(needle),
                "{params:?}: {}",
                error.message()
            );
        }
    }

    #[test]
    fn staged_fuse_transport_requires_exact_parameters_on_retry() {
        let params = BTreeMap::from([
            ("data_transport".into(), "raw-batch-http".into()),
            ("max_inflight".into(), "8".into()),
        ]);
        let stage = MountRecord {
            driver: "fuse".into(),
            parameters: params.clone(),
            volume_id: "vol-x".into(),
            source: "/volumes/vol-x".into(),
            readonly: false,
            kind: "stage".into(),
            shared_mount_id: None,
        };
        assert!(stage.owns_stage("vol-x", "/volumes/vol-x", "fuse", &params));
        assert!(!stage.owns_stage("vol-x", "/volumes/vol-x", "fuse", &BTreeMap::new()));
        for (key, value) in [("data_transport", "raw-http"), ("max_inflight", "9")] {
            let mut changed = params.clone();
            changed.insert(key.into(), value.into());
            assert!(!stage.owns_stage("vol-x", "/volumes/vol-x", "fuse", &changed));
        }
    }
    #[test]
    fn native_parameters_do_not_redirect_credentials_or_accept_invalid_limits() {
        let native = BTreeMap::from([
            ("driver".into(), "kernel".into()),
            ("rpc_slots".into(), "8".into()),
            ("cache_bytes".into(), "67108864".into()),
        ]);
        assert!(validate_parameters(&native).is_ok());
        for (key, value) in [
            ("kernel_server", "192.0.2.1:9"),
            ("guard_binary", "/tmp/guard"),
            ("read_bps", "-1"),
            ("write_percent", "101"),
            ("rpc_slots", "65"),
            ("cache_bytes", "1"),
        ] {
            let mut invalid = native.clone();
            invalid.insert(key.into(), value.into());
            assert!(validate_parameters(&invalid).is_err(), "accepted {key}");
        }
        assert!(validate_parameters(&BTreeMap::from([("rpc_slots".into(), "8".into())])).is_err());
    }
    #[test]
    fn native_and_fuse_mount_types_cannot_impersonate_each_other() {
        assert!(matches_driver("kernel", "dtfs"));
        assert!(matches_driver("fuse", "fuse.dtfs"));
        assert!(matches_driver("bind", "dtfs"));
        assert!(matches_driver("bind", "fuse.dtfs"));
        for (driver, fs) in [
            ("kernel", "fuse.dtfs"),
            ("fuse", "dtfs"),
            ("fuse", "fuse.dtfs-fake"),
            ("kernel", "ext4"),
            ("bind", "ext4"),
        ] {
            assert!(!matches_driver(driver, fs));
        }
        let old: MountRecord = serde_json::from_value(json!({"volume_id":"vol-x", "source":"/volumes/vol-x", "readonly":false, "kind":"stage"})).unwrap();
        assert_eq!(old.driver, "fuse");
        assert!(old.parameters.is_empty());
    }
    #[test]
    fn percentage_rate_uses_minimum() {
        let p = BTreeMap::from([
            ("link_capacity_bps".into(), "20000000000".into()),
            ("read_percent".into(), "50".into()),
            ("read_bps".into(), "1000".into()),
        ]);
        assert_eq!(effective_rate(&p, "read").unwrap(), Some(1000));
        let zero = BTreeMap::from([("read_bps".into(), "0".into())]);
        assert_eq!(effective_rate(&zero, "read").unwrap(), Some(0));
    }
    #[test]
    fn block_mode_is_rejected() {
        assert!(capabilities(&[VolumeCapability {
            access_type: Some(volume_capability::AccessType::Block(Default::default())),
            access_mode: Some(volume_capability::AccessMode { mode: 1 })
        }])
        .is_err());
    }
    #[test]
    fn volume_handles_accept_legacy_and_csidata_forms() {
        let legacy = format!("vol-{}", "Ab12".repeat(16));
        assert!(is_legacy_volume_id(&legacy));
        assert_eq!(volume_root(&legacy), Some(format!("/volumes/{legacy}")));
        assert_eq!(
            volume_root("csidata:Kf7QaZ2m").as_deref(),
            Some("/.csidata/Kf7QaZ2m")
        );
        assert_eq!(
            volume_root("csidata:abcd1234").as_deref(),
            Some("/.csidata/abcd1234")
        );
        let bad = [
            String::new(),
            "vol-".into(),
            format!("vol-{}", "g".repeat(64)),
            format!("vol-{}", "0".repeat(63)),
            "csidata:".into(),
            "csidata:short".into(),
            "csidata:toolong12".into(),
            "csidata:abcd-234".into(),
            "csidata:abcd 234".into(),
            "csidata:abcd/234".into(),
        ];
        for handle in &bad {
            assert_eq!(volume_root(handle), None, "{handle:?}");
        }
    }
    #[test]
    fn csidata_parameters_are_allowlisted_and_data_plane_bound() {
        let kernel = BTreeMap::from([
            ("csidata".into(), "true".into()),
            ("driver".into(), "kernel".into()),
        ]);
        assert!(validate_parameters(&kernel).is_ok());
        let bind = BTreeMap::from([
            ("csidata".into(), "true".into()),
            ("driver".into(), "bind".into()),
            ("bind_base".into(), "/srv/dtfs/.csidata".into()),
        ]);
        assert!(validate_parameters(&bind).is_ok());
        let mut with_snap = kernel.clone();
        with_snap.insert("snap-from".into(), "snap-abc".into());
        assert!(validate_parameters(&with_snap).is_ok());
        // The empty placeholder rendered into the StorageClass is legal too.
        assert!(
            validate_parameters(&BTreeMap::from([("snap-from".into(), String::new())])).is_ok()
        );
        assert!(validate_parameters(&BTreeMap::from([("csidata".into(), "false".into())])).is_ok());
        for value in ["yes", "TRUE", ""] {
            let params = BTreeMap::from([("csidata".into(), value.into())]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "csidata={value:?}"
            );
        }
        // The `.csidata` layout is kernel-only; the FUSE default is refused.
        assert_eq!(
            validate_parameters(&BTreeMap::from([("csidata".into(), "true".into())]))
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );
        assert_eq!(
            validate_parameters(&BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "fuse".into()),
            ]))
            .unwrap_err()
            .code(),
            tonic::Code::InvalidArgument
        );
    }
    #[test]
    fn csidata_volume_context_reports_subdir_and_provenance() {
        let record = VolumeRecord {
            id: "csidata:Kf7QaZ2m".into(),
            name: "pvc".into(),
            path: "/.csidata/Kf7QaZ2m".into(),
            capacity: 0,
            parameters: BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "kernel".into()),
            ]),
            source: String::new(),
            ready: true,
        };
        let plain = volume(&record);
        assert_eq!(
            plain.volume_context.get("subdir").map(String::as_str),
            Some("/.csidata/Kf7QaZ2m")
        );
        assert!(plain.content_source.is_none());
        let cloned = VolumeRecord {
            id: "csidata:Zz9Yy8Xx".into(),
            source: "/.csidata/Kf7QaZ2m".into(),
            ..record
        };
        match volume(&cloned).content_source.and_then(|s| s.r#type) {
            Some(volume_content_source::Type::Volume(v)) => {
                assert_eq!(v.volume_id, "csidata:Kf7QaZ2m")
            }
            other => panic!("expected volume provenance, got {other:?}"),
        }
    }
    #[tokio::test]
    async fn rollback_keeps_the_record_when_cleanup_fails_and_retry_succeeds() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let quota_failures = Arc::new(AtomicUsize::new(1));
        let quota_failures_server = quota_failures.clone();
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                let quota_failures_conn = quota_failures_server.clone();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.split_once(':').and_then(|(name, value)| {
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    while request.len() < header_end + length {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                    }
                    let body: serde_json::Value =
                        serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
                    let op = body["op"].as_str().unwrap_or_default();
                    let failure = match op {
                        "stat" => Some((2, "missing")),
                        "quota_set"
                            if quota_failures_conn
                                .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |left| {
                                    left.checked_sub(1)
                                })
                                .is_ok() =>
                        {
                            Some((122, "quota below usage"))
                        }
                        "remove_tree" => Some((5, "cleanup denied")),
                        _ => None,
                    };
                    let response = match failure {
                        Some((code, message)) => {
                            json!({"ok": false, "error": {"code": code, "message": message}})
                        }
                        None => json!({"ok": true, "result": {}}),
                    };
                    let body = serde_json::to_vec(&response).unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(head.as_bytes()).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                });
            }
        });
        let root = std::env::temp_dir().join(format!("dtfs-csi-rollback-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let token_file = root.join("token");
        std::fs::write(&token_file, "test-token\n").unwrap();
        let state_file = root.join("state.json");
        let driver = Driver::open(
            state_file.clone(),
            endpoint,
            token_file,
            "node".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let request = || CreateVolumeRequest {
            name: "rollback-retry".into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }],
            ..Default::default()
        };
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(request()),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::ResourceExhausted);
        let vid = id("vol", "rollback-retry");
        let registry: Registry =
            serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
        let record = registry
            .volumes
            .get(&vid)
            .expect("a failed cleanup must retain the record");
        assert!(!record.ready);
        // The retained record lets the same name resume and converge instead
        // of hitting the orphan-adoption refusal.
        let volume = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(request()),
        )
        .await
        .unwrap()
        .into_inner()
        .volume
        .unwrap();
        assert_eq!(volume.volume_id, vid);
        let registry: Registry =
            serde_json::from_slice(&std::fs::read(&state_file).unwrap()).unwrap();
        assert!(registry.volumes.get(&vid).unwrap().ready);
        let _ = std::fs::remove_dir_all(&root);
    }

    struct FakeExec {
        calls: std::sync::Mutex<Vec<Vec<OsString>>>,
        fail: bool,
    }

    impl FakeExec {
        fn new(fail: bool) -> Self {
            Self {
                calls: std::sync::Mutex::new(Vec::new()),
                fail,
            }
        }
        fn calls(&self) -> Vec<Vec<OsString>> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl CommandExec for FakeExec {
        fn run<'a>(&'a self, argv: Vec<OsString>) -> ExecFuture<'a> {
            self.calls.lock().unwrap().push(argv);
            let fail = self.fail;
            Box::pin(async move {
                if fail {
                    Err(Status::internal("exec failed"))
                } else {
                    Ok(())
                }
            })
        }
    }

    #[tokio::test]
    async fn bind_command_executor_covers_argv_rollback_and_failure_paths() {
        let plan = BindPlan {
            source: PathBuf::from("/base/Ab3dE9xZ"),
        };
        let target = Path::new("/stage");

        let exec = FakeExec::new(false);
        run_bind_mount(&exec, &plan, target, |_| Ok(Some("dtfs".into())))
            .await
            .unwrap();
        assert_eq!(
            exec.calls(),
            vec![vec![
                OsString::from("mount"),
                OsString::from("--bind"),
                OsString::from("/base/Ab3dE9xZ"),
                OsString::from("/stage"),
            ]]
        );

        // A mount that does not show dtfs is rolled back with umount.
        let exec = FakeExec::new(false);
        let error = run_bind_mount(&exec, &plan, target, |_| Ok(Some("ext4".into())))
            .await
            .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert_eq!(
            exec.calls(),
            vec![
                vec![
                    OsString::from("mount"),
                    OsString::from("--bind"),
                    OsString::from("/base/Ab3dE9xZ"),
                    OsString::from("/stage"),
                ],
                vec![OsString::from("umount"), OsString::from("/stage")],
            ]
        );

        // A failing executor stops before the mountinfo probe.
        let exec = FakeExec::new(true);
        let error = run_bind_mount(&exec, &plan, target, |_| {
            panic!("probe must not run after an exec failure")
        })
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::Internal);
        assert_eq!(exec.calls().len(), 1);

        let exec = FakeExec::new(false);
        run_bind_unmount(&exec, target).await.unwrap();
        assert_eq!(
            exec.calls(),
            vec![vec![OsString::from("umount"), OsString::from("/stage")]]
        );
    }

    #[tokio::test]
    async fn local_driver_starts_without_a_token_and_probes_ready() {
        let root = std::env::temp_dir().join(format!("dtfs-csi-local-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-a".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let ready =
            <Driver as identity_server::Identity>::probe(&driver, Request::new(ProbeRequest {}))
                .await
                .unwrap()
                .into_inner()
                .ready;
        assert_eq!(ready, Some(true), "bind-only nodes are ready without HTTP");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn kernel_stage_without_http_backend_fails_with_a_clear_error() {
        let root =
            std::env::temp_dir().join(format!("dtfs-csi-local-stage-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-a".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let id8 = "Kf7QaZ2m";
        let request = NodeStageVolumeRequest {
            volume_id: format!("csidata:{id8}"),
            staging_target_path: root.join("stage").to_string_lossy().into_owned(),
            volume_capability: Some(VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }),
            volume_context: [
                ("subdir".to_string(), format!("/.csidata/{id8}")),
                ("driver".to_string(), "kernel".to_string()),
                ("csidata".to_string(), "true".to_string()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        let error =
            <Driver as node_server::Node>::node_stage_volume(&driver, Request::new(request))
                .await
                .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error.message().contains("DTFS_ENDPOINT"),
            "{}",
            error.message()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bind_plan_validates_base_and_id8_and_builds_bind_argv() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!("dtfs-csi-bind-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let base = root.join("base");
        std::fs::create_dir_all(base.join("Kf7QaZ2m")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mountinfo = format!("36 25 0:32 / {} rw - dtfs dtfs rw\n", root.display());
        let no_profiles = BTreeMap::new();
        let mut params =
            BTreeMap::from([("bind_base".into(), base.to_string_lossy().into_owned())]);
        let plan = bind_plan_from(
            "csidata:Kf7QaZ2m",
            "/.csidata/Kf7QaZ2m",
            &params,
            None,
            &no_profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(plan.source, base.join("Kf7QaZ2m"));
        // A literal host path under the base is accepted too.
        let host_subdir = base.join("Kf7QaZ2m");
        let plan = bind_plan_from(
            "csidata:Kf7QaZ2m",
            &host_subdir.to_string_lossy(),
            &params,
            None,
            &no_profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(plan.source, host_subdir);
        assert_eq!(
            bind_mount_argv(&plan.source, Path::new("/stage")),
            vec![
                std::ffi::OsString::from("--bind"),
                plan.source.as_os_str().to_owned(),
                std::ffi::OsString::from("/stage"),
            ]
        );
        // Environment base is used when the parameter is absent.
        let env_plan = bind_plan_from(
            "csidata:Kf7QaZ2m",
            "/.csidata/Kf7QaZ2m",
            &BTreeMap::new(),
            Some(&base.to_string_lossy()),
            &no_profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(env_plan.source, base.join("Kf7QaZ2m"));

        for (volume_id, subdir, base_value, info) in [
            (
                "vol-x",
                "/.csidata/Kf7QaZ2m",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:short",
                "/.csidata/Kf7QaZ2m",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/.csidata/Other123",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/etc/passwd",
                base.to_string_lossy().into_owned(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/.csidata/Kf7QaZ2m",
                "/srv/../etc".into(),
                mountinfo.clone(),
            ),
            (
                "csidata:Kf7QaZ2m",
                "/.csidata/Kf7QaZ2m",
                base.to_string_lossy().into_owned(),
                "36 25 0:32 / /tmp rw - ext4 /dev/vda1 rw\n".into(),
            ),
        ] {
            params.insert("bind_base".into(), base_value.clone());
            assert!(
                bind_plan_from(volume_id, subdir, &params, None, &no_profiles, &info).is_err(),
                "{volume_id} {subdir} {base_value}"
            );
        }
        // Missing source directory is a failed precondition.
        params.insert("bind_base".into(), base.to_string_lossy().into_owned());
        std::fs::remove_dir_all(base.join("Kf7QaZ2m")).unwrap();
        assert!(bind_plan_from(
            "csidata:Kf7QaZ2m",
            "/.csidata/Kf7QaZ2m",
            &params,
            None,
            &no_profiles,
            &mountinfo
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn bind_profiles_resolve_multiple_mounts_and_fail_closed() {
        use std::os::unix::fs::PermissionsExt;
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-profiles-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&root);
        let eph_mount = root.join("dtfs");
        let bos_mount = root.join("dtfs-bos");
        let eph_base = eph_mount.join(".csidata");
        let bos_base = bos_mount.join(".csidata");
        std::fs::create_dir_all(eph_base.join("EphVol01")).unwrap();
        std::fs::create_dir_all(bos_base.join("BosVol02")).unwrap();
        std::fs::set_permissions(&eph_base, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&bos_base, std::fs::Permissions::from_mode(0o700)).unwrap();

        let spec = format!(
            "ephemeral={},bos={}",
            eph_base.display(),
            bos_base.display()
        );
        let profiles = parse_bind_profiles(&spec).unwrap();
        assert_eq!(profiles.len(), 2);

        let mountinfo = format!(
            "36 25 0:32 / {} rw - dtfs dtfs rw\n\
             37 25 0:33 / {} rw - dtfs dtfs rw\n",
            eph_mount.display(),
            bos_mount.display()
        );
        let bos_params = BTreeMap::from([
            ("driver".into(), "bind".into()),
            ("csidata".into(), "true".into()),
            ("bind_profile".into(), "bos".into()),
        ]);
        assert!(validate_parameters(&bos_params).is_ok());
        let bos_plan = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &bos_params,
            Some(&eph_base.to_string_lossy()),
            &profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(bos_plan.source, bos_base.join("BosVol02"));

        let eph_params = BTreeMap::from([
            ("driver".into(), "bind".into()),
            ("csidata".into(), "true".into()),
            ("bind_profile".into(), "ephemeral".into()),
        ]);
        let eph_plan = bind_plan_from(
            "csidata:EphVol01",
            "/.csidata/EphVol01",
            &eph_params,
            None,
            &profiles,
            &mountinfo,
        )
        .unwrap();
        assert_eq!(eph_plan.source, eph_base.join("EphVol01"));

        // Unknown profile fails closed with InvalidArgument.
        let unknown = BTreeMap::from([("bind_profile".into(), "missing".into())]);
        let err = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &unknown,
            None,
            &profiles,
            &mountinfo,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        // Profile not covered by a live dtfs mount fails closed.
        let only_eph_mountinfo = format!("36 25 0:32 / {} rw - dtfs dtfs rw\n", eph_mount.display());
        let err = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &bos_params,
            None,
            &profiles,
            &only_eph_mountinfo,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // Non-0700 base directory fails closed.
        std::fs::set_permissions(&bos_base, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = bind_plan_from(
            "csidata:BosVol02",
            "/.csidata/BosVol02",
            &bos_params,
            None,
            &profiles,
            &mountinfo,
        )
        .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);
        std::fs::set_permissions(&bos_base, std::fs::Permissions::from_mode(0o700)).unwrap();

        // Malformed DTFS_CSI_BIND_PROFILES fail closed.
        for bad in [
            "bos",
            "bos=",
            "bad/name=/srv/dtfs/.csidata",
            "bos=/srv/../etc",
            "bos=relative/path",
            "bos=/srv/dtfs/.csidata/",
            "bos=/srv/dtfs/.csidata,bos=/srv/dtfs-bos/.csidata",
        ] {
            assert_eq!(
                parse_bind_profiles(bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad:?}"
            );
        }

        // Parameter validation rejects bind_profile on non-bind drivers and with bind_base.
        for bad_params in [
            BTreeMap::from([
                ("driver".into(), "kernel".into()),
                ("bind_profile".into(), "bos".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("bind_profile".into(), "bos".into()),
                ("bind_base".into(), "/srv/dtfs-bos/.csidata".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("bind_profile".into(), "bad/profile".into()),
            ]),
        ] {
            assert_eq!(
                validate_parameters(&bad_params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad_params:?}"
            );
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn kernel_optional_mount_parameters_validate_and_build_argv() {
        let params = BTreeMap::from([
            ("driver".into(), "kernel".into()),
            ("csidata".into(), "true".into()),
            ("local_meta".into(), "true".into()),
            ("rpc_slots".into(), "32".into()),
            ("cache_bytes".into(), "268435456".into()),
        ]);
        assert!(validate_parameters(&params).is_ok());
        let contract = MountContract::parse(&params).unwrap();
        assert_eq!(contract.local_meta_value("kernel"), Some("true"));
        assert_eq!(contract.local_meta_value("fuse"), None);
        let mut cmd = Command::new("dtfs");
        cmd.arg("mount");
        append_kernel_mount_args(&mut cmd, &contract, &params);
        assert!(cmd.as_std().get_args().eq([
            "mount",
            "--rpc-slots",
            "32",
            "--local-meta",
            "true",
        ]));

        // Default kernel params add no extra kernel args.
        let empty = BTreeMap::new();
        let mut default_cmd = Command::new("dtfs");
        default_cmd.arg("mount");
        append_kernel_mount_args(&mut default_cmd, &MountContract::default(), &empty);
        assert!(default_cmd.as_std().get_args().eq(["mount"]));

        // owns_stage distinguishes local_meta, rpc_slots, cache_bytes, and bind_profile.
        let stage = MountRecord {
            driver: "kernel".into(),
            parameters: params.clone(),
            volume_id: "csidata:Kf7QaZ2m".into(),
            source: "/.csidata/Kf7QaZ2m".into(),
            readonly: false,
            kind: "stage".into(),
            shared_mount_id: None,
        };
        assert!(stage.owns_stage("csidata:Kf7QaZ2m", "/.csidata/Kf7QaZ2m", "kernel", &params));
        for (key, value) in [
            ("local_meta", "false"),
            ("rpc_slots", "16"),
            ("cache_bytes", "67108864"),
        ] {
            let mut changed = params.clone();
            changed.insert(key.into(), value.into());
            assert!(!stage.owns_stage(
                "csidata:Kf7QaZ2m",
                "/.csidata/Kf7QaZ2m",
                "kernel",
                &changed
            ));
        }

        // statfs_usage is explicitly refused fail-closed (unsupported by dtfs CLI).
        for driver in ["kernel", "bind", "fuse"] {
            let bad = BTreeMap::from([
                ("driver".into(), driver.into()),
                ("statfs_usage".into(), "path".into()),
            ]);
            let err = validate_parameters(&bad).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument);
            assert!(err.message().contains("statfs_usage"), "{}", err.message());
        }
        // local_meta is kernel-only and must be true|false.
        for bad in [
            BTreeMap::from([
                ("driver".into(), "kernel".into()),
                ("local_meta".into(), "on".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "fuse".into()),
                ("local_meta".into(), "true".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("local_meta".into(), "true".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "bind".into()),
                ("cache_bytes".into(), "67108864".into()),
            ]),
        ] {
            assert_eq!(
                validate_parameters(&bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "{bad:?}"
            );
        }
    }

    #[test]
    fn bind_base_parameter_fails_closed() {
        for bad in ["relative", "/", "//", "/srv/../etc", "/srv/dtfs/"] {
            let params = BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "bind".into()),
                ("bind_base".into(), bad.into()),
            ]);
            assert!(validate_parameters(&params).is_err(), "{bad:?}");
        }
    }

    #[tokio::test]
    async fn encoded_authority_probe_reaches_the_csi_service_through_the_guard() {
        use prost::Message;
        let root = std::env::temp_dir().join(format!("dtfs-csi-guard-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-a".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let public = root.join("csi.sock");
        let internal_dir = root.join("internal");
        let internal = crate::udsguard::internal_socket(&internal_dir, &public).unwrap();
        let listener = crate::udsguard::bind_private_socket(&internal)
            .await
            .unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server = tokio::spawn(
            tonic::transport::Server::builder()
                .add_service(identity_server::IdentityServer::new(driver))
                .serve_with_incoming_shutdown(
                    tokio_stream::wrappers::UnixListenerStream::new(listener),
                    crate::udsguard::wait_for_shutdown(stop_rx.clone()),
                ),
        );
        let proxy = tokio::spawn(crate::udsguard::serve_proxy(
            public.clone(),
            internal.clone(),
            0o600,
            crate::udsguard::wait_for_shutdown(stop_rx),
        ));
        for _ in 0..100 {
            if public.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let data = crate::udsguard::raw_h2::unary(
            &public,
            "%2Fvar%2Flib%2Fkubelet%2Fplugins_registry%2Fcsi.sock",
            "/csi.v1.Identity/Probe",
            &[],
        )
        .await
        .expect("guarded Probe");
        let probe = ProbeResponse::decode(&data[5..]).expect("ProbeResponse");
        assert_eq!(probe.ready, Some(true));

        let _ = stop_tx.send(true);
        let server_result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("csi server hung")
            .expect("csi task panicked");
        assert!(server_result.is_ok(), "{server_result:?}");
        let proxy_result = tokio::time::timeout(Duration::from_secs(10), proxy)
            .await
            .expect("proxy hung")
            .expect("proxy task panicked");
        assert!(proxy_result.is_ok(), "{proxy_result:?}");
        assert!(!public.exists(), "public guard socket must be removed");
        assert!(
            !internal.starts_with(crate::udsguard::KUBELET_PLUGINS_REGISTRY),
            "private socket must not live in the kubelet watch dir"
        );
        crate::udsguard::cleanup_internal(&internal);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn random_id8_draws_eight_alphanumerics() {
        let mut seen = std::collections::BTreeSet::new();
        for _ in 0..64 {
            let id = random_id8().unwrap();
            assert!(is_id8(&id), "{id}");
            seen.insert(id);
        }
        assert!(seen.len() > 1, "the CSPRNG must not be constant");
    }

    // ---- H5: bounded mount-child reaping and the degraded-node gate ------

    fn test_driver(tag: &str) -> Driver {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-csi-h5-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        Driver::open_local(
            dir.join("registry.json"),
            "node-a".into(),
            "/bin/true".into(),
        )
        .unwrap()
    }

    #[tokio::test]
    async fn degraded_node_fails_mount_rpcs_fast() {
        let driver = test_driver("degraded");
        driver.degraded.store(true, Ordering::SeqCst);
        let status = node_server::Node::node_stage_volume(
            &driver,
            Request::new(NodeStageVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        let status = node_server::Node::node_publish_volume(
            &driver,
            Request::new(NodePublishVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        let status = node_server::Node::node_unstage_volume(
            &driver,
            Request::new(NodeUnstageVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
        let status = node_server::Node::node_unpublish_volume(
            &driver,
            Request::new(NodeUnpublishVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable, "{status:?}");
    }

    #[tokio::test]
    async fn reap_child_bounded_reaps_a_killable_child() {
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd.spawn().unwrap();
        let degraded = Arc::new(AtomicBool::new(false));
        let started = std::time::Instant::now();
        reap_child_bounded(child, degraded.clone(), "test child".into()).await;
        assert!(!degraded.load(Ordering::SeqCst));
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "bounded reap must not wait for the child's natural lifetime"
        );
    }

    // ---- A3-29: the registry file exists from the first start ------------

    #[test]
    fn local_driver_seeds_an_empty_registry_file() {
        let driver = test_driver("seed-registry");
        let path = driver.state_file.clone();
        assert!(
            path.exists(),
            "Driver::open_local must seed registry.json so the operator delete gate can read it"
        );
        let registry: Registry = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
        assert!(registry.mounts.is_empty());
        assert!(registry.volumes.is_empty());
    }

    // ---- H6: keyed locks keep slow RPCs off the registry -----------------

    #[tokio::test]
    async fn keyed_locks_serialize_only_the_same_key() {
        let driver = test_driver("op-locks");
        let first = driver.op_lock("vol:x");
        let guard = first.lock().await;
        let other = driver.op_lock("vol:y");
        let _ = tokio::time::timeout(Duration::from_millis(100), other.lock())
            .await
            .expect("different keys must not serialize");
        let same = driver.op_lock("vol:x");
        assert!(
            tokio::time::timeout(Duration::from_millis(100), same.lock())
                .await
                .is_err(),
            "the same key must serialize"
        );
        drop(guard);
        let _ = tokio::time::timeout(Duration::from_millis(100), same.lock())
            .await
            .expect("the same key frees after the holder drops");
    }

    #[tokio::test]
    async fn slow_rpc_on_one_volume_does_not_block_registry_reads() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move {
            loop {
                let (mut socket, _) = listener.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut request = Vec::new();
                    let mut buf = [0u8; 4096];
                    let header_end = loop {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            return;
                        }
                        request.extend_from_slice(&buf[..n]);
                        if let Some(pos) = request.windows(4).position(|w| w == b"\r\n\r\n") {
                            break pos + 4;
                        }
                    };
                    let headers = String::from_utf8_lossy(&request[..header_end]).to_string();
                    let length = headers
                        .lines()
                        .find_map(|line| {
                            line.split_once(':').and_then(|(name, value)| {
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().ok())
                                    .flatten()
                            })
                        })
                        .unwrap_or(0);
                    while request.len() < header_end + length {
                        let n = socket.read(&mut buf).await.unwrap();
                        if n == 0 {
                            break;
                        }
                        request.extend_from_slice(&buf[..n]);
                    }
                    let body: serde_json::Value =
                        serde_json::from_slice(&request[header_end..header_end + length]).unwrap();
                    let op = body["op"].as_str().unwrap_or_default();
                    // Delay the backend identity probe: with the registry
                    // mutex held across RPCs this would stall every other RPC.
                    if op == "stat" {
                        tokio::time::sleep(Duration::from_millis(600)).await;
                    }
                    let response = if op == "stat" {
                        json!({"ok": false, "error": {"code": 2, "message": "missing"}})
                    } else {
                        json!({"ok": true, "result": {}})
                    };
                    let body = serde_json::to_vec(&response).unwrap();
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                        body.len()
                    );
                    socket.write_all(head.as_bytes()).await.unwrap();
                    socket.write_all(&body).await.unwrap();
                });
            }
        });
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-h6-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let token_file = root.join("token");
        std::fs::write(&token_file, "test-token\n").unwrap();
        let driver = Driver::open(
            root.join("state.json"),
            endpoint,
            token_file,
            "node".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        let request = || CreateVolumeRequest {
            name: "slow-volume".into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 0,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }],
            ..Default::default()
        };
        let creating = {
            let driver = driver.clone();
            tokio::spawn(async move {
                <Driver as controller_server::Controller>::create_volume(
                    &driver,
                    Request::new(request()),
                )
                .await
            })
        };
        tokio::time::sleep(Duration::from_millis(100)).await;
        // H6 regression: the registry read must not queue behind the in-flight
        // create's slow stat RPC.
        let started = std::time::Instant::now();
        let listed = <Driver as controller_server::Controller>::list_volumes(
            &driver,
            Request::new(ListVolumesRequest::default()),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        assert!(listed.into_inner().entries.is_empty());
        assert!(
            elapsed < Duration::from_millis(300),
            "registry read blocked for {elapsed:?} behind a slow provisioning RPC"
        );
        let created = creating
            .await
            .unwrap()
            .unwrap()
            .into_inner()
            .volume
            .unwrap();
        assert_eq!(created.volume_id, id("vol", "slow-volume"));
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- H7: deadline vs unreachable and snapshot convergence ------------

    #[test]
    fn deadline_convergence_matches_snapshot_name_and_path() {
        let rows = json!([
            {"name": "snap-a", "path": "/volumes/a", "durable": true},
            {"name": "snap-b", "path": "/volumes/b", "durable": true},
        ]);
        assert!(find_snapshot(&rows, "snap-a", "/volumes/a").is_some());
        assert!(find_snapshot(&rows, "snap-a", "/volumes/b").is_none());
        assert!(find_snapshot(&rows, "snap-c", "/volumes/a").is_none());
    }

    #[tokio::test]
    async fn rpc_errors_distinguish_deadline_from_unreachable() {
        // A listener that accepts and never answers -> client timeout.
        let silent = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = silent.local_addr().unwrap();
        let server = tokio::spawn(async move {
            let (_socket, _) = silent.accept().await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        });
        let client = reqwest::Client::builder()
            .timeout(Duration::from_millis(200))
            .build()
            .unwrap();
        let error = client
            .post(format!("http://{addr}/api/v1/rpc"))
            .json(&json!({"op": "status"}))
            .send()
            .await
            .expect_err("the silent server cannot answer");
        assert!(error.is_timeout(), "{error:?}");
        assert_eq!(
            map_rpc_send_error(error).code(),
            tonic::Code::DeadlineExceeded
        );
        server.abort();
        // A closed port -> connect error -> unavailable.
        let closed = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let error = client
            .post(format!("http://{closed_addr}/api/v1/rpc"))
            .json(&json!({"op": "status"}))
            .send()
            .await
            .expect_err("the closed port cannot connect");
        assert_eq!(map_rpc_send_error(error).code(), tonic::Code::Unavailable);
    }

    // ---- B11-C4: capability ledger and snapshot fail-closed ----------------

    fn local_driver_for_test(tag: &str) -> (Driver, PathBuf) {
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-{tag}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-test".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();
        (driver, root)
    }

    fn snapshot_record(id: &str, state: &str, durable: bool) -> SnapshotRecord {
        SnapshotRecord {
            id: id.into(),
            name: id.into(),
            source_id: "vol-source".into(),
            path: format!("snapshot:{id}"),
            created: 0,
            size: 1 << 20,
            state: state.into(),
            pct: if state == "READY" { 100 } else { 0 },
            local_first: false,
            durable,
        }
    }

    fn restore_request(name: &str, snapshot_id: &str) -> CreateVolumeRequest {
        CreateVolumeRequest {
            name: name.into(),
            capacity_range: Some(CapacityRange {
                required_bytes: 1 << 20,
                limit_bytes: 0,
            }),
            volume_capabilities: vec![VolumeCapability {
                access_type: Some(volume_capability::AccessType::Mount(Default::default())),
                access_mode: Some(volume_capability::AccessMode { mode: 1 }),
            }],
            volume_content_source: Some(VolumeContentSource {
                r#type: Some(volume_content_source::Type::Snapshot(
                    volume_content_source::SnapshotSource {
                        snapshot_id: snapshot_id.into(),
                    },
                )),
            }),
            ..Default::default()
        }
    }

    #[test]
    fn ready_to_use_requires_backend_durability() {
        // Legacy synchronous records carry no `durable` field and no state;
        // they deserialize as durable and stay ready.
        let legacy: SnapshotRecord = serde_json::from_value(json!({
            "id": "snap-legacy",
            "name": "snap-legacy",
            "source_id": "vol-x",
            "path": "snapshot:snap-legacy",
            "created": 0,
            "size": 0,
            "state": "",
            "pct": 0,
            "local_first": false
        }))
        .unwrap();
        assert!(legacy.durable, "legacy records were synchronously durable");
        assert!(snapshot(&legacy).ready_to_use);
        // Everything without a backend durability confirmation reports
        // ready_to_use=false, including a READY state without `durable:true`.
        for (state, durable) in [
            ("LOCAL_ONLY", false),
            ("UPLOADING", false),
            ("FAILED", false),
            ("READY", false),
        ] {
            let record = snapshot_record("snap-x", state, durable);
            assert!(
                !snapshot(&record).ready_to_use,
                "state={state} durable={durable} must not be ready"
            );
        }
        assert!(snapshot(&snapshot_record("snap-x", "READY", true)).ready_to_use);
    }

    #[test]
    fn backend_snapshot_status_fails_closed_without_durable() {
        let (state, pct, durable) = snapshot_status_fields(&json!({
            "state": "READY", "pct": 100, "durable": true
        }));
        assert_eq!((state.as_str(), pct, durable), ("READY", 100, true));
        // READY without durable:true is demoted to UPLOADING so the refresh
        // loop keeps polling and ready_to_use never flips on a string alone.
        for status in [
            json!({"state": "READY", "pct": 100}),
            json!({"state": "READY", "pct": 100, "durable": false}),
        ] {
            let (state, _, durable) = snapshot_status_fields(&status);
            assert_eq!((state.as_str(), durable), ("UPLOADING", false), "{status}");
        }
        let (state, pct, durable) = snapshot_status_fields(&json!({
            "state": "UPLOADING", "pct": 37, "durable": false
        }));
        assert_eq!((state.as_str(), pct, durable), ("UPLOADING", 37, false));
        let (state, _, durable) = snapshot_status_fields(&json!({}));
        assert_eq!((state.as_str(), durable), ("LOCAL_ONLY", false));
    }

    #[tokio::test]
    async fn restore_from_a_nondurable_snapshot_fails_closed() {
        let (driver, root) = local_driver_for_test("restore-fail-closed");
        {
            let mut state = driver.state.lock().await;
            state.volumes.insert(
                "vol-source".into(),
                VolumeRecord {
                    id: "vol-source".into(),
                    name: "source".into(),
                    path: "/volumes/vol-source".into(),
                    capacity: 1 << 20,
                    parameters: BTreeMap::new(),
                    source: String::new(),
                    ready: true,
                },
            );
            for (id, snap_state, durable) in [
                ("snap-local", "LOCAL_ONLY", false),
                ("snap-uploading", "UPLOADING", false),
                ("snap-ready-no-durable", "READY", false),
                ("snap-failed", "FAILED", false),
            ] {
                state
                    .snapshots
                    .insert(id.into(), snapshot_record(id, snap_state, durable));
            }
        }
        for snapshot_id in [
            "snap-local",
            "snap-uploading",
            "snap-ready-no-durable",
            "snap-failed",
        ] {
            let name = format!("restore-{snapshot_id}");
            let error = <Driver as controller_server::Controller>::create_volume(
                &driver,
                Request::new(restore_request(&name, snapshot_id)),
            )
            .await
            .unwrap_err();
            assert_eq!(
                error.code(),
                tonic::Code::FailedPrecondition,
                "{snapshot_id}: {error:?}"
            );
            assert!(
                error.message().contains("restore is refused"),
                "{snapshot_id}: {}",
                error.message()
            );
            // Fail-closed means no provisioning record is left behind.
            assert!(
                !driver
                    .state
                    .lock()
                    .await
                    .volumes
                    .contains_key(&id("vol", &name)),
                "{snapshot_id}: a refused restore must not reserve the volume name"
            );
        }
        // A durable READY snapshot passes the restore gate. Without an HTTP
        // control plane the clone then fails on the missing control plane —
        // a different failure than the snapshot gate, proving it advanced.
        driver.state.lock().await.snapshots.insert(
            "snap-durable".into(),
            snapshot_record("snap-durable", "READY", true),
        );
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(restore_request("restore-durable", "snap-durable")),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(
            error
                .message()
                .contains("HTTP control plane is not configured"),
            "durable restore must advance past the snapshot gate: {}",
            error.message()
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn clone_from_a_non_ready_volume_is_refused() {
        let (driver, root) = local_driver_for_test("clone-not-ready");
        driver.state.lock().await.volumes.insert(
            "vol-halfbuilt".into(),
            VolumeRecord {
                id: "vol-halfbuilt".into(),
                name: "halfbuilt".into(),
                path: "/volumes/vol-halfbuilt".into(),
                capacity: 1 << 20,
                parameters: BTreeMap::new(),
                source: String::new(),
                ready: false,
            },
        );
        let mut request = restore_request("clone-not-ready", "");
        request.volume_content_source = Some(VolumeContentSource {
            r#type: Some(volume_content_source::Type::Volume(
                volume_content_source::VolumeSource {
                    volume_id: "vol-halfbuilt".into(),
                },
            )),
        });
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(request),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::FailedPrecondition);
        assert!(error.message().contains("not complete"), "{error:?}");
        // An unknown source volume stays NotFound, matching csi-sanity.
        let mut missing = restore_request("clone-missing", "");
        missing.volume_content_source = Some(VolumeContentSource {
            r#type: Some(volume_content_source::Type::Volume(
                volume_content_source::VolumeSource {
                    volume_id: "vol-does-not-exist".into(),
                },
            )),
        });
        let error = <Driver as controller_server::Controller>::create_volume(
            &driver,
            Request::new(missing),
        )
        .await
        .unwrap_err();
        assert_eq!(error.code(), tonic::Code::NotFound);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn advertised_capabilities_match_the_ledger_manifest() {
        let (driver, root) = local_driver_for_test("capability-ledger");
        let manifest = capabilities::manifest();

        let plugin = <Driver as identity_server::Identity>::get_plugin_capabilities(
            &driver,
            Request::new(GetPluginCapabilitiesRequest {}),
        )
        .await
        .unwrap()
        .into_inner()
        .capabilities;
        let plugin_values: Vec<i32> = plugin
            .iter()
            .map(|cap| match &cap.r#type {
                Some(plugin_capability::Type::Service(service)) => service.r#type,
                other => panic!("unexpected plugin capability {other:?}"),
            })
            .collect();
        assert_eq!(plugin_values, capabilities::PLUGIN_SERVICE_CAPABILITIES);
        let manifest_plugin: Vec<i64> = manifest["plugin_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cap| cap["type"].as_i64().unwrap())
            .collect();
        assert_eq!(
            manifest_plugin,
            plugin_values.iter().map(|v| *v as i64).collect::<Vec<_>>()
        );

        let controller = <Driver as controller_server::Controller>::controller_get_capabilities(
            &driver,
            Request::new(ControllerGetCapabilitiesRequest {}),
        )
        .await
        .unwrap()
        .into_inner()
        .capabilities;
        let controller_values: Vec<i32> = controller
            .iter()
            .map(|cap| match &cap.r#type {
                Some(controller_service_capability::Type::Rpc(rpc)) => rpc.r#type,
                other => panic!("unexpected controller capability {other:?}"),
            })
            .collect();
        assert_eq!(controller_values, capabilities::CONTROLLER_RPC_CAPABILITIES);
        let manifest_controller: Vec<i64> = manifest["controller_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cap| cap["rpc"].as_i64().unwrap())
            .collect();
        assert_eq!(
            manifest_controller,
            controller_values
                .iter()
                .map(|v| *v as i64)
                .collect::<Vec<_>>()
        );

        let node = <Driver as node_server::Node>::node_get_capabilities(
            &driver,
            Request::new(NodeGetCapabilitiesRequest {}),
        )
        .await
        .unwrap()
        .into_inner()
        .capabilities;
        let node_values: Vec<i32> = node
            .iter()
            .map(|cap| match &cap.r#type {
                Some(node_service_capability::Type::Rpc(rpc)) => rpc.r#type,
                other => panic!("unexpected node capability {other:?}"),
            })
            .collect();
        assert_eq!(node_values, capabilities::NODE_RPC_CAPABILITIES);
        let manifest_node: Vec<i64> = manifest["node_capabilities"]
            .as_array()
            .unwrap()
            .iter()
            .map(|cap| cap["rpc"].as_i64().unwrap())
            .collect();
        assert_eq!(
            manifest_node,
            node_values.iter().map(|v| *v as i64).collect::<Vec<_>>()
        );

        // Every RPC the ledger refuses answers UNIMPLEMENTED with the ledger
        // reason (no silent "not implemented" drift).
        let publish = <Driver as controller_server::Controller>::controller_publish_volume(
            &driver,
            Request::new(ControllerPublishVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(publish.code(), tonic::Code::Unimplemented);
        assert!(publish.message().contains("attachRequired=false"));
        for (service, rpc) in [
            ("Controller", "ControllerGetVolume"),
            ("Controller", "ControllerModifyVolume"),
        ] {
            let entry = capabilities::rpc_row(service, rpc).unwrap();
            assert_eq!(entry.verdict, capabilities::Verdict::NotAdvertised);
            assert!(!entry.reason.is_empty());
        }
        let expand = <Driver as node_server::Node>::node_expand_volume(
            &driver,
            Request::new(NodeExpandVolumeRequest::default()),
        )
        .await
        .unwrap_err();
        assert_eq!(expand.code(), tonic::Code::Unimplemented);
        assert!(expand.message().contains("node_expansion_required=false"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn volume_mount_group_parser_and_o1_root_apply_never_recurse() {
        use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

        assert_eq!(parse_mount_group("").unwrap(), None);
        assert_eq!(parse_mount_group("0").unwrap(), Some(0));
        assert_eq!(parse_mount_group("1000").unwrap(), Some(1000));
        assert_eq!(parse_mount_group("4294967295").unwrap(), Some(u32::MAX));
        for bad in ["-1", "+1000", "abc", "1000 ", " 1000", "4294967296", "10\0"] {
            assert_eq!(
                parse_mount_group(bad).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "invalid mount group {bad:?} must be rejected"
            );
        }

        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-mount-group-o1-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let nested = root.join("nested");
        let child = nested.join("keep-mode.txt");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::write(&child, b"data").unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&nested, std::fs::Permissions::from_mode(0o700)).unwrap();
        std::fs::set_permissions(&child, std::fs::Permissions::from_mode(0o600)).unwrap();

        // Use current process egid so the test works for both root and non-root runners.
        // SAFETY: getegid has no preconditions or side effects.
        let gid = unsafe { libc::getegid() };
        apply_mount_group_o1(&root, gid).unwrap();

        let root_meta = std::fs::symlink_metadata(&root).unwrap();
        assert_eq!(root_meta.gid(), gid);
        assert_eq!(root_meta.permissions().mode() & 0o2777, 0o2770);

        // Strictly O(1): descendants must NOT be walked or modified.
        assert_eq!(
            std::fs::symlink_metadata(&nested)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o700
        );
        assert_eq!(
            std::fs::symlink_metadata(&child)
                .unwrap()
                .permissions()
                .mode()
                & 0o7777,
            0o600
        );

        // Idempotent second call succeeds and preserves mode bits.
        apply_mount_group_o1(&root, gid).unwrap();
        assert_eq!(
            std::fs::symlink_metadata(&root)
                .unwrap()
                .permissions()
                .mode()
                & 0o2777,
            0o2770
        );

        // Symlink targets must be rejected fail-closed.
        let link = root.join("link");
        symlink(&nested, &link).unwrap();
        assert_eq!(
            apply_mount_group_o1(&link, gid).unwrap_err().code(),
            tonic::Code::FailedPrecondition
        );

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn fuse_v2_storageclass_parameters_validate_and_forward_cleanly() {
        // Default / omitted FUSE parameters enable --allow-other true by default.
        let mut default_cmd = Command::new("dtfs");
        default_cmd.arg("mount");
        append_fuse_transport_args(&mut default_cmd, &BTreeMap::new(), "vol-default", None);
        assert!(default_cmd
            .as_std()
            .get_args()
            .eq(["mount", "--allow-other", "true"]));

        // Full FUSE v2 clientd StorageClass parameters validate and forward accurately,
        // scoping cache_dir per-volume and omitting static metrics_listen ports.
        let vol_id = format!("vol-{}", "a".repeat(64));
        let expected_cache_dir = scoped_fuse_v2_cache_dir("/var/lib/dtfs/fuse-cache", &vol_id);
        let clientd_params = BTreeMap::from([
            ("driver".into(), "fuse".into()),
            ("fuse_engine".into(), "v2".into()),
            ("data_plane".into(), "clientd".into()),
            ("clientd_addr".into(), "127.0.0.1:7945".into()),
            ("rpc_endpoint".into(), "http://192.0.2.23:7941".into()),
            ("cache_dir".into(), "/var/lib/dtfs/fuse-cache".into()),
            ("allow_other".into(), "true".into()),
            ("allow_weakened_fsync".into(), "true".into()),
            ("fuse_passthrough".into(), "auto".into()),
            ("fuse_io_uring".into(), "on".into()),
            ("fuse_splice".into(), "off".into()),
            ("metrics_listen".into(), "127.0.0.1:9190".into()),
            ("exclusive".into(), "true".into()),
        ]);
        assert!(validate_parameters(&clientd_params).is_ok());

        let mut cmd = Command::new("dtfs");
        cmd.arg("mount");
        append_fuse_transport_args(&mut cmd, &clientd_params, &vol_id, None);
        assert!(cmd.as_std().get_args().eq([
            "mount",
            "--fuse-engine",
            "v2",
            "--data-plane",
            "clientd",
            "--clientd-addr",
            "127.0.0.1:7945",
            "--rpc-endpoint",
            "http://192.0.2.23:7941",
            "--cache-dir",
            expected_cache_dir.as_str(),
            "--allow-other",
            "true",
            "--allow-weakened-fsync",
            "true",
            "--fuse-passthrough",
            "auto",
            "--fuse-io-uring",
            "on",
            "--fuse-splice",
            "off",
        ]));

        // Embedded v2 with bare host:port rpc_endpoint and exclusive=true (no isolated-writeback needed).
        let embedded_params = BTreeMap::from([
            ("fuse_engine".into(), "v2".into()),
            ("data_plane".into(), "embedded".into()),
            ("rpc_endpoint".into(), "192.0.2.23:7941".into()),
            ("cache_dir".into(), "/data/dtfs-cache".into()),
            ("exclusive".into(), "true".into()),
        ]);
        assert!(validate_parameters(&embedded_params).is_ok());
        let c = MountContract::parse(&embedded_params).unwrap();
        assert_eq!(c.exclusive_value("fuse"), Some("true"));

        // Legacy FUSE still allows shared rpc_endpoint / allow_other / allow_weakened_fsync.
        let legacy_shared = BTreeMap::from([
            ("fuse_engine".into(), "legacy".into()),
            ("rpc_endpoint".into(), "127.0.0.1:7921".into()),
            ("allow_other".into(), "false".into()),
            ("allow_weakened_fsync".into(), "false".into()),
        ]);
        assert!(validate_parameters(&legacy_shared).is_ok());
    }

    #[test]
    fn fuse_v2_storageclass_parameters_fail_closed_on_invalid_values_and_wrong_drivers() {
        for (key, val) in [
            ("fuse_engine", "v3"),
            ("fuse_engine", ""),
            ("data_plane", "direct"),
            ("clientd_addr", "not-a-socket"),
            ("clientd_addr", "localhost:7945"),
            ("rpc_endpoint", ""),
            ("rpc_endpoint", "http://"),
            ("rpc_endpoint", "ftp://127.0.0.1:7941"),
            ("rpc_endpoint", "127.0.0.1 7941"),
            ("cache_dir", "relative/cache"),
            ("cache_dir", "/"),
            ("cache_dir", "/var/lib/dtfs/"),
            ("cache_dir", "/var/../tmp/cache"),
            ("allow_other", "yes"),
            ("allow_weakened_fsync", "1"),
            ("fuse_passthrough", "true"),
            ("fuse_io_uring", "false"),
            ("fuse_splice", "yes"),
            ("metrics_listen", "bad-addr"),
            ("coherence_endpoint", "ftp://127.0.0.1:17930"),
            ("coherence_endpoint", ""),
        ] {
            let params = BTreeMap::from([(key.into(), val.into())]);
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "expected InvalidArgument for {key}={val:?}"
            );
        }

        // Contradictory combinations fail closed.
        for bad in [
            vec![("fuse_engine", "v2"), ("data_plane", "legacy")],
            vec![("fuse_engine", "legacy"), ("data_plane", "embedded")],
            vec![("fuse_engine", "legacy"), ("data_plane", "clientd")],
            vec![("data_plane", "embedded"), ("clientd_addr", "127.0.0.1:7945")],
            vec![("fuse_engine", "legacy"), ("cache_dir", "/var/lib/dtfs/cache")],
            vec![("fuse_engine", "legacy"), ("fuse_passthrough", "on")],
            vec![("data_plane", "legacy"), ("metrics_listen", "127.0.0.1:9190")],
        ] {
            let params: BTreeMap<String, String> = bad
                .iter()
                .map(|(k, v)| ((*k).to_owned(), (*v).to_owned()))
                .collect();
            assert_eq!(
                validate_parameters(&params).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "expected conflict InvalidArgument for {bad:?}"
            );
        }

        // All 11 FUSE v2 parameters are rejected on driver=kernel and driver=bind.
        let valid_v2_pairs = [
            ("fuse_engine", "v2"),
            ("data_plane", "embedded"),
            ("clientd_addr", "127.0.0.1:7945"),
            ("rpc_endpoint", "127.0.0.1:7941"),
            ("cache_dir", "/var/lib/dtfs/cache"),
            ("allow_other", "true"),
            ("allow_weakened_fsync", "true"),
            ("fuse_passthrough", "auto"),
            ("fuse_io_uring", "auto"),
            ("fuse_splice", "auto"),
            ("metrics_listen", "127.0.0.1:9190"),
            ("coherence_endpoint", "http://127.0.0.1:17930"),
        ];
        for driver in ["kernel", "bind"] {
            for (k, v) in valid_v2_pairs {
                let params = BTreeMap::from([
                    ("driver".into(), driver.into()),
                    (k.into(), v.into()),
                ]);
                let err = validate_parameters(&params).unwrap_err();
                assert_eq!(
                    err.code(),
                    tonic::Code::InvalidArgument,
                    "driver={driver} accepted {k}={v}"
                );
                assert!(
                    err.message().contains("requires driver=fuse"),
                    "driver={driver} {k}: {}",
                    err.message()
                );
            }
        }
    }

    #[test]
    fn mount_info_returns_last_topmost_entry_and_normalizes_paths() {
        let mountinfo = concat!(
            "10 1 8:1 / /var/lib/kubelet/stage rw - ext4 /dev/vda1 rw\n",
            "11 10 0:42 / /var/lib/kubelet/stage rw,relatime - fuse.dtfs dtfs rw\n",
            "20 1 0:43 / /var/lib/kubelet/over rw - dtfs dtfs rw\n",
            "21 20 0:44 / /var/lib/kubelet/over ro - tmpfs tmpfs ro\n",
        );
        // Stacked mounts return the LAST (topmost) matching line.
        assert_eq!(
            mount_info_from_text(mountinfo, Path::new("/var/lib/kubelet/stage")).unwrap(),
            Some("fuse.dtfs".to_owned())
        );
        assert_eq!(
            mount_info_from_text(mountinfo, Path::new("/var/lib/kubelet/over")).unwrap(),
            Some("tmpfs".to_owned())
        );
        // Non-canonical path spellings normalize before matching.
        assert_eq!(
            mount_info_from_text(mountinfo, Path::new("//var/lib/./kubelet/stage/")).unwrap(),
            Some("fuse.dtfs".to_owned())
        );
        let entry = mount_entry_from_text(mountinfo, Path::new("/var/lib/kubelet/over/"))
            .unwrap()
            .unwrap();
        assert!(entry.readonly);
        assert_eq!(entry.dev_id, "0:44");
        assert_eq!(entry.fstype, "tmpfs");

        // Driver::mount_path normalizes //, ., and trailing /.
        assert_eq!(
            Driver::mount_path("//var/lib/./kubelet/stage/").unwrap(),
            PathBuf::from("/var/lib/kubelet/stage")
        );
        for bad in ["/", "///", "/.", "relative", "/a/../b"] {
            assert!(Driver::mount_path(bad).is_err(), "{bad:?}");
        }

        // mountinfo_covers_dtfs accepts fuse.dtfs and respects stacked mounts.
        assert!(mountinfo_covers_dtfs(
            mountinfo,
            "/var/lib/kubelet/stage/.csidata"
        ));
        assert!(!mountinfo_covers_dtfs(
            mountinfo,
            "/var/lib/kubelet/over/.csidata"
        ));
    }

    #[test]
    fn per_volume_cache_dir_scoping_cleanup_and_metrics_listen_isolation() {
        let base = std::env::temp_dir().join(format!(
            "dtfs-csi-cache-scope-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base_str = base.to_string_lossy().into_owned();
        let vol_a = format!("vol-{}", "1".repeat(64));
        let vol_b = format!("vol-{}", "2".repeat(64));
        let dir_a = scoped_fuse_v2_cache_dir(&base_str, &vol_a);
        let dir_b = scoped_fuse_v2_cache_dir(&base_str, &vol_b);
        assert_ne!(dir_a, dir_b);
        assert_eq!(Path::new(&dir_a).parent(), Some(base.as_path()));
        assert_eq!(
            Path::new(&dir_a).file_name().unwrap().to_str().unwrap().len(),
            16
        );

        // Creating both and cleaning vol_a leaves vol_b untouched.
        std::fs::create_dir_all(Path::new(&dir_a).join("stage")).unwrap();
        std::fs::write(Path::new(&dir_a).join("stage/spill.dat"), b"a").unwrap();
        std::fs::create_dir_all(Path::new(&dir_b).join("stage")).unwrap();
        std::fs::write(Path::new(&dir_b).join("stage/spill.dat"), b"b").unwrap();
        cleanup_scoped_fuse_v2_cache_dir(&base_str, &vol_a);
        assert!(!Path::new(&dir_a).exists());
        assert!(Path::new(&dir_b).join("stage/spill.dat").exists());

        // Static metrics_listen is NOT forwarded; ephemeral :0 IS forwarded.
        let mut cmd_static = Command::new("dtfs");
        cmd_static.arg("mount");
        let static_params = BTreeMap::from([
            ("cache_dir".into(), base_str.clone()),
            ("metrics_listen".into(), "127.0.0.1:9190".into()),
        ]);
        append_fuse_transport_args(&mut cmd_static, &static_params, &vol_a, None);
        let static_args: Vec<String> = cmd_static
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(!static_args.iter().any(|a| a == "--metrics-listen"));
        assert!(static_args.contains(&dir_a));
        assert!(static_args.windows(2).any(|w| w == ["--allow-other", "true"]));

        let mut cmd_ephemeral = Command::new("dtfs");
        cmd_ephemeral.arg("mount");
        let eph_params = BTreeMap::from([
            ("metrics_listen".into(), "127.0.0.1:0".into()),
            ("allow_other".into(), "false".into()),
        ]);
        append_fuse_transport_args(&mut cmd_ephemeral, &eph_params, &vol_b, None);
        let eph_args: Vec<String> = cmd_ephemeral
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(eph_args.windows(2).any(|w| w == ["--metrics-listen", "127.0.0.1:0"]));
        assert!(eph_args.windows(2).any(|w| w == ["--allow-other", "false"]));

        let _ = std::fs::remove_dir_all(&base);
    }

    #[tokio::test]
    async fn node_get_volume_stats_works_without_controller_state_volumes() {
        let (driver, root) = local_driver_for_test("stats-split-cluster");
        let vol_a = format!("vol-{}", "a".repeat(64));
        let vol_b = format!("vol-{}", "b".repeat(64));
        let target = "/var/lib/kubelet/pods/p1/volumes/dtfs/pvc-a";
        // Split Controller+Node: state.volumes is completely empty on the Node DaemonSet.
        {
            let mut state = driver.state.lock().await;
            assert!(state.volumes.is_empty());
            state.mounts.insert(
                target.into(),
                MountRecord {
                    driver: "fuse".into(),
                    parameters: BTreeMap::new(),
                    volume_id: vol_a.clone(),
                    source: "/var/lib/kubelet/stage/pvc-a".into(),
                    readonly: false,
                    kind: "publish".into(),
                    shared_mount_id: None,
                },
            );
        }
        let fake_statvfs = |_: &Path| -> Result<libc::statvfs, Status> {
            let mut s: libc::statvfs = unsafe { std::mem::zeroed() };
            s.f_frsize = 4096;
            s.f_blocks = 1024;
            s.f_bfree = 512;
            s.f_bavail = 512;
            s.f_files = 100;
            s.f_ffree = 90;
            s.f_favail = 90;
            Ok(s)
        };
        // 1) Recorded in state.mounts without state.volumes -> succeeds (even with trailing slash).
        let resp = driver
            .node_get_volume_stats_with(
                &NodeGetVolumeStatsRequest {
                    volume_id: vol_a.clone(),
                    volume_path: format!("{target}/"),
                    ..Default::default()
                },
                |_| Ok(Some("fuse.dtfs".into())),
                fake_statvfs,
            )
            .await
            .unwrap();
        assert_eq!(resp.usage.len(), 2);
        assert_eq!(resp.usage[0].used, 512 * 4096);

        // 2) Different volume claiming the same recorded path -> FailedPrecondition.
        let err = driver
            .node_get_volume_stats_with(
                &NodeGetVolumeStatsRequest {
                    volume_id: vol_b.clone(),
                    volume_path: target.into(),
                    ..Default::default()
                },
                |_| Ok(Some("fuse.dtfs".into())),
                fake_statvfs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // 3) Plugin restart (both state.volumes and state.mounts empty), live fuse.dtfs
        // mount with valid DTFS volume_id handle -> succeeds.
        driver.state.lock().await.mounts.clear();
        let resp = driver
            .node_get_volume_stats_with(
                &NodeGetVolumeStatsRequest {
                    volume_id: vol_b.clone(),
                    volume_path: target.into(),
                    ..Default::default()
                },
                |_| Ok(Some("fuse.dtfs".into())),
                fake_statvfs,
            )
            .await
            .unwrap();
        assert_eq!(resp.usage[0].total, 1024 * 4096);

        // 4) Nonexistent bogus volume_id or unmounted / relative path -> NotFound.
        let err = driver
            .node_get_volume_stats_with(
                &NodeGetVolumeStatsRequest {
                    volume_id: "nonexistent-vol".into(),
                    volume_path: target.into(),
                    ..Default::default()
                },
                |_| Ok(Some("fuse.dtfs".into())),
                fake_statvfs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let err = driver
            .node_get_volume_stats_with(
                &NodeGetVolumeStatsRequest {
                    volume_id: vol_a.clone(),
                    volume_path: "relative/path".into(),
                    ..Default::default()
                },
                |_| Ok(None),
                fake_statvfs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::NotFound);

        let err = driver
            .node_get_volume_stats_with(
                &NodeGetVolumeStatsRequest {
                    volume_id: vol_a,
                    volume_path: String::new(),
                    ..Default::default()
                },
                |_| Ok(None),
                fake_statvfs,
            )
            .await
            .unwrap_err();
        assert_eq!(err.code(), tonic::Code::InvalidArgument);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn node_publish_two_path_locks_sort_deterministically_and_dedup_equal_paths() {
        let (driver, root) = local_driver_for_test("two-path-locks");
        // Equal paths deduplicate to a single lock instead of self-deadlocking.
        let (g1, g2) = tokio::time::timeout(
            Duration::from_secs(1),
            driver.acquire_two_path_locks("/var/stage", "/var/stage"),
        )
        .await
        .expect("equal path lock must not self-deadlock");
        assert!(g2.is_none());
        drop(g1);

        // Opposite lock orders (a, b) and (b, a) across concurrent tasks never ABBA deadlock.
        let mut tasks = Vec::new();
        for i in 0..16 {
            let d = driver.clone();
            tasks.push(tokio::spawn(async move {
                let (a, b) = if i % 2 == 0 {
                    ("/var/stage/vol1", "/var/publish/pod1")
                } else {
                    ("/var/publish/pod1", "/var/stage/vol1")
                };
                let (_g1, _g2) = d.acquire_two_path_locks(a, b).await;
                tokio::task::yield_now().await;
            }));
        }
        tokio::time::timeout(Duration::from_secs(2), async {
            for t in tasks {
                t.await.unwrap();
            }
        })
        .await
        .expect("sorted two-path locks must not ABBA deadlock");

        // Holding (stage, target) blocks a concurrent NodeUnstage on path:<stage>.
        let locks = driver
            .acquire_two_path_locks("/var/stage/vol2", "/var/publish/pod2")
            .await;
        let stage_lock = driver.op_lock("path:/var/stage/vol2");
        assert!(
            tokio::time::timeout(Duration::from_millis(80), stage_lock.lock())
                .await
                .is_err(),
            "NodePublish lock must serialize concurrent NodeUnstage on stage path"
        );
        drop(locks);
        let _ = tokio::time::timeout(Duration::from_millis(200), stage_lock.lock())
            .await
            .expect("stage lock releases after publish guards drop");

        // Verify mount health probe on a live directory vs nonexistent path.
        assert!(is_mount_healthy(&root));
        assert!(!is_mount_dead(&root));
        assert!(!is_mount_healthy(&root.join("does-not-exist")));
        assert!(!is_mount_dead(&root.join("does-not-exist")));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn driver_bind_allows_fuse_dtfs_and_auto_exclusive_allowed_without_isolated_writeback() {
        use std::os::unix::fs::PermissionsExt;
        // 1) driver=fuse + fuse_engine=auto + exclusive=true is accepted without isolated-writeback.
        let auto_excl = BTreeMap::from([
            ("driver".into(), "fuse".into()),
            ("fuse_engine".into(), "auto".into()),
            ("exclusive".into(), "true".into()),
        ]);
        assert!(validate_parameters(&auto_excl).is_ok());

        // Legacy engine or legacy data_plane still requires isolated-writeback for exclusive=true.
        for bad in [
            BTreeMap::from([
                ("driver".into(), "fuse".into()),
                ("fuse_engine".into(), "legacy".into()),
                ("exclusive".into(), "true".into()),
            ]),
            BTreeMap::from([
                ("driver".into(), "fuse".into()),
                ("fuse_engine".into(), "auto".into()),
                ("data_plane".into(), "legacy".into()),
                ("exclusive".into(), "true".into()),
            ]),
        ] {
            let err = validate_parameters(&bad).unwrap_err();
            assert_eq!(err.code(), tonic::Code::InvalidArgument, "{bad:?}");
        }

        // 2) driver=bind accepts a fuse.dtfs host mount in mountinfo.
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-bind-fuse-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let base = root.join(".csidata");
        std::fs::create_dir_all(base.join("Ab12Cd34")).unwrap();
        std::fs::set_permissions(&base, std::fs::Permissions::from_mode(0o700)).unwrap();
        let mountinfo = format!("36 25 0:42 / {} rw - fuse.dtfs dtfs rw\n", root.display());
        let params = BTreeMap::from([
            ("driver".into(), "bind".into()),
            ("csidata".into(), "true".into()),
            ("bind_base".into(), base.to_string_lossy().into_owned()),
        ]);
        let plan = bind_plan_from(
            "csidata:Ab12Cd34",
            "/.csidata/Ab12Cd34",
            &params,
            None,
            &BTreeMap::new(),
            &mountinfo,
        )
        .unwrap();
        assert_eq!(plan.source, base.join("Ab12Cd34"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn idempotent_rpc_retries_once_on_stale_keepalive_reset() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use tokio::io::{AsyncReadExt, AsyncWriteExt};

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        let connections = Arc::new(AtomicUsize::new(0));
        let conns_srv = connections.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut socket, _)) = listener.accept().await else {
                    break;
                };
                let conn_num = conns_srv.fetch_add(1, Ordering::SeqCst);
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    // First request on this connection succeeds with keep-alive.
                    let n = socket.read(&mut buf).await.unwrap_or(0);
                    if n == 0 {
                        return;
                    }
                    let body = br#"{"ok":true,"result":{"ready":true}}"#;
                    let head = format!(
                        "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ncontent-length: {}\r\nconnection: keep-alive\r\n\r\n",
                        body.len()
                    );
                    let _ = socket.write_all(head.as_bytes()).await;
                    let _ = socket.write_all(body).await;
                    if conn_num == 0 {
                        // Simulate server IDLE_TIMEOUT closing the keep-alive socket
                        // right as the client writes the second request on it.
                        let _ = socket.read(&mut buf).await;
                        drop(socket);
                    }
                });
            }
        });

        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-keepalive-retry-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&root).unwrap();
        let token_file = root.join("token");
        std::fs::write(&token_file, "tok\n").unwrap();
        let driver = Driver::open(
            root.join("state.json"),
            endpoint,
            token_file,
            "node-ka".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap();

        // First call establishes the pooled keep-alive connection.
        assert_eq!(
            driver.rpc("status", json!({})).await.unwrap()["ready"],
            json!(true)
        );
        // Second call reuses the socket, gets closed mid-flight, retries once on a
        // fresh connection, and succeeds transparently.
        assert_eq!(
            driver.rpc("status", json!({})).await.unwrap()["ready"],
            json!(true)
        );
        assert!(connections.load(Ordering::SeqCst) >= 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn validates_all_six_per_mountpoint_parameters_for_kernel_and_fuse() {
        for drv in ["kernel", "fuse"] {
            let params = BTreeMap::from([
                ("driver".into(), drv.into()),
                ("shared_mount".into(), "true".into()),
                ("mount_key".into(), format!("sc-{drv}-main")),
                ("cache_path".into(), format!("/data/dtfs-cache/{drv}-main")),
                ("cache_disk_bytes".into(), "2Gi".into()),
                ("cache_memory_bytes".into(), "1Gi".into()),
                ("read_bps".into(), "80Mbps".into()),
                ("write_bps".into(), "10MB/s".into()),
                ("cpu_limit".into(), "500m".into()),
                ("max_conn_pool".into(), "8".into()),
            ]);
            validate_parameters(&params).unwrap_or_else(|e| panic!("driver={drv}: {e}"));
            assert_eq!(effective_rate(&params, "read").unwrap(), Some(80_000_000));
            assert_eq!(effective_rate(&params, "write").unwrap(), Some(80_000_000));
        }

        // Alias conflicts must fail closed.
        let conflict = BTreeMap::from([
            ("driver".into(), "fuse".into()),
            ("cache_path".into(), "/data/a".into()),
            ("cache_dir".into(), "/data/b".into()),
        ]);
        assert!(validate_parameters(&conflict).is_err());

        // Out-of-range cpu_limit or max_conn_pool must fail closed.
        let bad_cpu = BTreeMap::from([("driver".into(), "kernel".into()), ("cpu_limit".into(), "1m".into())]);
        assert!(validate_parameters(&bad_cpu).is_err());
        let bad_pool = BTreeMap::from([("driver".into(), "fuse".into()), ("max_conn_pool".into(), "0".into())]);
        assert!(validate_parameters(&bad_pool).is_err());
    }

    #[tokio::test]
    async fn selective_driver_mode_and_custom_driver_name_enforced() {
        use crate::csi::identity_server::Identity;
        let root = std::env::temp_dir().join(format!("dtfs-csi-sel-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let driver = Driver::open_local(
            root.join("state.json"),
            "node-sel".into(),
            PathBuf::from("/bin/true"),
        )
        .unwrap()
        .with_driver_name("v021.csi.dtfs.io")
        .unwrap()
        .with_enabled_drivers(vec!["kernel".into()])
        .unwrap();

        let info = driver
            .get_plugin_info(Request::new(GetPluginInfoRequest {}))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(info.name, "v021.csi.dtfs.io");
        assert!(driver.require_driver_enabled("kernel").is_ok());
        let err = driver.require_driver_enabled("fuse").unwrap_err();
        assert_eq!(err.code(), tonic::Code::FailedPrecondition);

        // Adding a FUSE delegate socket enables driver=fuse routing without enabling local FUSE.
        let delegated = driver.with_fuse_delegate_socket(root.join("fuse.sock"));
        assert!(!delegated.is_driver_locally_enabled("fuse"));
        assert!(delegated.require_driver_enabled("fuse").is_ok());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn csidata_fuse_v2_bos_storageclass_validates_forwards_and_unstages_cleanly() {
        use crate::csi::node_server::Node;

        let bos_fuse_params = BTreeMap::from([
            ("csidata".into(), "true".into()),
            ("driver".into(), "fuse".into()),
            ("fuse_engine".into(), "v2".into()),
            ("data_plane".into(), "embedded".into()),
            ("rpc_endpoint".into(), "192.0.2.23:7941".into()),
            ("cache_dir".into(), "/data/dtfs-fuse-v2-cache".into()),
            ("exclusive".into(), "true".into()),
            ("allow_other".into(), "true".into()),
            ("allow_weakened_fsync".into(), "true".into()),
            ("fuse_io_uring".into(), "on".into()),
            ("fuse_splice".into(), "on".into()),
            ("metrics_listen".into(), "127.0.0.1:0".into()),
            ("coherence_endpoint".into(), "http://192.0.2.23:7940".into()),
        ]);
        assert!(is_fuse_v2_params(&bos_fuse_params));
        validate_parameters(&bos_fuse_params).expect("dtfs-bos-fuse params must validate");

        // Legacy FUSE with csidata=true MUST remain rejected.
        for legacy in [
            BTreeMap::from([("csidata".into(), "true".into())]),
            BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "fuse".into()),
            ]),
            BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "fuse".into()),
                ("fuse_engine".into(), "legacy".into()),
            ]),
            BTreeMap::from([
                ("csidata".into(), "true".into()),
                ("driver".into(), "fuse".into()),
                ("data_plane".into(), "legacy".into()),
            ]),
        ] {
            assert!(!is_fuse_v2_params(&legacy), "{legacy:?}");
            assert_eq!(
                validate_parameters(&legacy).unwrap_err().code(),
                tonic::Code::InvalidArgument,
                "legacy csidata FUSE {legacy:?} must be rejected"
            );
        }

        // Verify exact argv forwarding for dtfs-bos-fuse and fallback to DTFS_FUSE_RPC_ENDPOINT.
        let vol_id = "csidata:BosFus01";
        let expected_cache = scoped_fuse_v2_cache_dir("/data/dtfs-fuse-v2-cache", vol_id);
        let mut cmd = Command::new("dtfs");
        cmd.arg("mount");
        append_fuse_transport_args(&mut cmd, &bos_fuse_params, vol_id, Some("127.0.0.1:9999"));
        let args: Vec<String> = cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        // Explicit rpc_endpoint wins over default_rpc_endpoint.
        assert!(args.windows(2).any(|w| w == ["--rpc-endpoint", "192.0.2.23:7941"]));
        assert!(!args.iter().any(|a| a == "127.0.0.1:9999"));
        assert!(args.windows(2).any(|w| w == ["--fuse-engine", "v2"]));
        assert!(args.windows(2).any(|w| w == ["--data-plane", "embedded"]));
        assert!(args.windows(2).any(|w| w == ["--cache-dir", expected_cache.as_str()]));
        assert!(args.windows(2).any(|w| w == ["--allow-other", "true"]));
        assert!(args.windows(2).any(|w| w == ["--allow-weakened-fsync", "true"]));
        assert!(args.windows(2).any(|w| w == ["--fuse-io-uring", "on"]));
        assert!(args.windows(2).any(|w| w == ["--fuse-splice", "on"]));
        assert!(args.windows(2).any(|w| w == ["--metrics-listen", "127.0.0.1:0"]));
        assert!(args
            .windows(2)
            .any(|w| w == ["--coherence-endpoint", "http://192.0.2.23:7940"]));

        // When rpc_endpoint is omitted from params, default_rpc_endpoint (DTFS_FUSE_RPC_ENDPOINT) is passed.
        let mut params_no_rpc = bos_fuse_params.clone();
        params_no_rpc.remove("rpc_endpoint");
        let mut fallback_cmd = Command::new("dtfs");
        fallback_cmd.arg("mount");
        append_fuse_transport_args(
            &mut fallback_cmd,
            &params_no_rpc,
            vol_id,
            Some("192.0.2.23:7941"),
        );
        let fallback_args: Vec<String> = fallback_cmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert!(fallback_args
            .windows(2)
            .any(|w| w == ["--rpc-endpoint", "192.0.2.23:7941"]));

        // NodeStageVolume rejects legacy csidata:<id8> driver=fuse without FUSE v2 params.
        let (driver, root) = local_driver_for_test("csidata-fuse-v2");
        let stage_path = root.join("stage");
        let mount_cap = VolumeCapability {
            access_type: Some(volume_capability::AccessType::Mount(Default::default())),
            access_mode: Some(volume_capability::AccessMode { mode: 1 }),
        };
        let legacy_req = NodeStageVolumeRequest {
            volume_id: vol_id.into(),
            staging_target_path: stage_path.to_string_lossy().into_owned(),
            volume_capability: Some(mount_cap.clone()),
            volume_context: [
                ("subdir".into(), "/.csidata/BosFus01".into()),
                ("driver".into(), "fuse".into()),
            ]
            .into_iter()
            .collect(),
            ..Default::default()
        };
        assert_eq!(
            driver
                .node_stage_volume(Request::new(legacy_req))
                .await
                .unwrap_err()
                .code(),
            tonic::Code::InvalidArgument
        );

        // NodeStageVolume accepts csidata:<id8> with FUSE v2 params past all parameter/csidata gates
        // (reaching spawn of the test client binary rather than failing with InvalidArgument).
        let mut v2_context: std::collections::HashMap<String, String> =
            bos_fuse_params.clone().into_iter().collect();
        v2_context.insert("subdir".into(), "/.csidata/BosFus01".into());
        let v2_stage_err = driver
            .node_stage_volume(Request::new(NodeStageVolumeRequest {
                volume_id: vol_id.into(),
                staging_target_path: stage_path.to_string_lossy().into_owned(),
                volume_capability: Some(mount_cap),
                volume_context: v2_context,
                ..Default::default()
            }))
            .await
            .unwrap_err();
        assert_eq!(
            v2_stage_err.code(),
            tonic::Code::Internal,
            "expected spawn exit from /bin/true, not validation error: {v2_stage_err}"
        );
        assert!(
            v2_stage_err.message().contains("DTFS FUSE mount exited"),
            "{}",
            v2_stage_err.message()
        );

        // NodeUnstageVolume on a staged csidata:<id8> driver=fuse volume removes state and
        // cleans up its per-volume scoped FUSE v2 cache directory.
        let cache_base = root.join("dtfs-fuse-v2-cache");
        let cache_base_str = cache_base.to_string_lossy().into_owned();
        let scoped_dir = PathBuf::from(scoped_fuse_v2_cache_dir(&cache_base_str, vol_id));
        std::fs::create_dir_all(scoped_dir.join("stage")).unwrap();
        std::fs::write(scoped_dir.join("stage/spill.dat"), b"payload").unwrap();
        let mut staged_params = bos_fuse_params.clone();
        staged_params.insert("cache_dir".into(), cache_base_str.clone());
        {
            let mut state = driver.state.lock().await;
            state.mounts.insert(
                stage_path.to_string_lossy().into_owned(),
                MountRecord {
                    driver: "fuse".into(),
                    parameters: staged_params,
                    volume_id: vol_id.into(),
                    source: "/.csidata/BosFus01".into(),
                    readonly: false,
                    kind: "stage".into(),
                    shared_mount_id: None,
                },
            );
            driver.persist(&state).unwrap();
        }
        driver
            .node_unstage_volume(Request::new(NodeUnstageVolumeRequest {
                volume_id: vol_id.into(),
                staging_target_path: stage_path.to_string_lossy().into_owned(),
            }))
            .await
            .expect("node_unstage_volume must succeed for csidata FUSE v2");
        assert!(!scoped_dir.exists(), "scoped FUSE v2 cache dir must be cleaned up");
        assert!(!driver
            .state
            .lock()
            .await
            .mounts
            .contains_key(&stage_path.to_string_lossy().into_owned()));

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn v030_csi_validates_and_propagates_hard_limits_qos_and_quotas_to_kernel_and_fuse() {
        let mut params = BTreeMap::new();
        params.insert("max_dirty_bytes".into(), "512Mi".into());
        params.insert("max_cached_inodes".into(), "65536".into());
        params.insert("max_open_files".into(), "8192".into());
        params.insert("read_iops".into(), "20000".into());
        params.insert("write_iops".into(), "10000".into());
        params.insert("read_bytes_per_sec".into(), "500MB/s".into());
        params.insert("write_bytes_per_sec".into(), "250MiB/s".into());
        params.insert("quota_bytes".into(), "10Gi".into());
        params.insert("quota_inodes".into(), "100000".into());
        params.insert("max_rss_bytes".into(), "2Gi".into());

        // Valid for both driver=kernel and driver=fuse.
        for driver in ["kernel", "fuse"] {
            let mut p = params.clone();
            p.insert("driver".into(), driver.into());
            validate_parameters(&p)
                .unwrap_or_else(|e| panic!("validate_parameters failed for {driver}: {e}"));
        }

        // Invalid values rejected fail-closed.
        for (k, bad) in [
            ("max_dirty_bytes", "0"),
            ("max_cached_inodes", "0"),
            ("max_open_files", "0"),
            ("read_iops", "not-a-number"),
            ("write_bytes_per_sec", "bogus"),
            ("max_rss_bytes", "invalid"),
        ] {
            let mut bad_p = params.clone();
            bad_p.insert("driver".into(), "fuse".into());
            bad_p.insert(k.into(), bad.into());
            assert!(
                validate_parameters(&bad_p).is_err(),
                "expected {k}={bad} to fail validation"
            );
        }

        let expected_pairs = [
            ("--max-dirty-bytes", "536870912"),
            ("--max-cached-inodes", "65536"),
            ("--max-open-files", "8192"),
            ("--max-read-iops", "20000"),
            ("--max-write-iops", "10000"),
            ("--max-read-bps", "500000000"),
            ("--max-write-bps", "262144000"),
            ("--quota-bytes", "10737418240"),
            ("--quota-files", "100000"),
            ("--max-rss-bytes", "2147483648"),
        ];

        // 1. Per-PVC kernel mount propagation (`append_kernel_mount_args`).
        let mut kp = params.clone();
        kp.insert("driver".into(), "kernel".into());
        let kcontract = MountContract::parse(&kp).unwrap();
        let mut kcmd = Command::new("dtfs");
        append_kernel_mount_args(&mut kcmd, &kcontract, &kp);
        let kargs: Vec<String> = kcmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for (flag, val) in expected_pairs {
            let pos = kargs
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing {flag} in kernel args: {kargs:?}"));
            assert_eq!(kargs.get(pos + 1).map(String::as_str), Some(val));
        }

        // 2. Per-PVC FUSE v2 mount propagation (`append_fuse_transport_args`).
        let mut fp = params.clone();
        fp.insert("driver".into(), "fuse".into());
        fp.insert("fuse_engine".into(), "v2".into());
        let mut fcmd = Command::new("dtfs");
        append_fuse_transport_args(&mut fcmd, &fp, "vol-test-1", None);
        let fargs: Vec<String> = fcmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for (flag, val) in expected_pairs {
            let pos = fargs
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing {flag} in FUSE args: {fargs:?}"));
            assert_eq!(fargs.get(pos + 1).map(String::as_str), Some(val));
        }

        // 3. SharedMountSpec propagation to BOTH `dtfs mount` AND `dtfs-clientd` JSON config.
        let spec = shared_mount::SharedMountSpec::from_parameters("kernel", &kp, None, None).unwrap();
        let mut scmd = Command::new("dtfs");
        append_shared_spec_hard_limit_args(&mut scmd, &spec);
        let sargs: Vec<String> = scmd
            .as_std()
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        for (flag, val) in expected_pairs {
            let pos = sargs
                .iter()
                .position(|a| a == flag)
                .unwrap_or_else(|| panic!("missing {flag} in shared args: {sargs:?}"));
            assert_eq!(sargs.get(pos + 1).map(String::as_str), Some(val));
        }
        let mut clientd_cfg = json!({});
        apply_shared_spec_to_clientd_json(&mut clientd_cfg, &spec);
        assert_eq!(clientd_cfg["max_dirty_bytes_total"], 536_870_912u64);
        assert_eq!(clientd_cfg["max_read_iops"], 20_000u64);
        assert_eq!(clientd_cfg["max_write_iops"], 10_000u64);
        assert_eq!(clientd_cfg["max_read_bytes_per_sec"], 500_000_000u64);
        assert_eq!(clientd_cfg["max_write_bytes_per_sec"], 262_144_000u64);
        assert_eq!(clientd_cfg["max_rss_bytes"], 2_147_483_648u64);
    }

    #[tokio::test]
    async fn f_p0_12_child_guard_kills_and_reaps_on_early_drop_and_reservation_rollback() {
        // 1. ChildGuard kills & reaps spawned daemon automatically when dropped armed.
        let mut cmd = Command::new("sleep");
        cmd.arg("30")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        let child = cmd.spawn().unwrap();
        let pid = child.id().unwrap();
        let degraded = Arc::new(AtomicBool::new(false));
        {
            let _guard = ChildGuard::new(child, degraded.clone(), "test early-drop".into());
        }
        // Wait briefly for Drop's async reaper task to reap the process.
        let mut reaped = false;
        for _ in 0..40 {
            let status_path = format!("/proc/{pid}/stat");
            if !Path::new(&status_path).exists() {
                reaped = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        assert!(
            reaped,
            "F-P0-12: ChildGuard Drop must kill and reap spawned daemon (pid={pid})"
        );
        assert!(!degraded.load(Ordering::SeqCst));

        // 2. Reservation rollback (`release_shared_stage_reservation`) removes only the
        //    failed PVC's stage_key while preserving sibling surviving PVCs.
        let driver = test_driver("fp0-12-reservation");
        let mid = "fuse-default-abcdef012345".to_owned();
        let mut staged = BTreeMap::new();
        staged.insert("/var/stage/pvc-live".to_owned(), "vol-live".to_owned());
        staged.insert("/var/stage/pvc-failing".to_owned(), "vol-failing".to_owned());
        {
            let mut s = driver.state.lock().await;
            s.shared_mounts.insert(
                mid.clone(),
                shared_mount::SharedMountRecord {
                    mount_id: mid.clone(),
                    driver: "fuse".into(),
                    mount_key: "default".into(),
                    host_mountpoint: "/tmp/nonexistent-shared-mp-fp0-12".into(),
                    dev_id: "0:99".into(),
                    daemon_pid: None,
                    metrics_addr: None,
                    dtf1_addr: None,
                    cache_path: "/tmp/cache-fp0-12".into(),
                    cache_disk_bytes: 0,
                    cache_memory_bytes: 0,
                    ram_read_bytes: 0,
                    ram_write_bytes: 0,
                    read_bps: None,
                    write_bps: None,
                    cpu_limit_milli: None,
                    cgroup_path: None,
                    max_conn_pool: 4,
                    exclusive: false,
                    server_root: "/volumes".into(),
                    staged_paths: staged,
                },
            );
            driver.persist(&s).unwrap();
        }
        driver
            .release_shared_stage_reservation(&mid, "/var/stage/pvc-failing")
            .await;
        {
            let s = driver.state.lock().await;
            let rec = s
                .shared_mounts
                .get(&mid)
                .expect("shared mount must survive while sibling PVC remains staged");
            assert!(!rec.staged_paths.contains_key("/var/stage/pvc-failing"));
            assert_eq!(
                rec.staged_paths.get("/var/stage/pvc-live").map(String::as_str),
                Some("vol-live")
            );
        }
        // Releasing the last remaining staged PVC tears down & removes the shared mount record.
        driver
            .release_shared_stage_reservation(&mid, "/var/stage/pvc-live")
            .await;
        assert!(
            !driver.state.lock().await.shared_mounts.contains_key(&mid),
            "releasing the final reservation must clean up the shared mount record"
        );
    }

    #[tokio::test]
    async fn f_p1_16_async_mount_health_and_statvfs_probes_isolate_blocking_with_timeout() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-fp1-16-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&root).unwrap();

        assert!(is_mount_healthy_async(&root).await);
        assert!(!is_mount_dead_async(&root).await);
        assert!(!is_mount_healthy_async(&root.join("missing")).await);
        assert!(!is_mount_dead_async(&root.join("missing")).await);
        assert!(statvfs_path_async(&root).await.is_ok());

        // (a) Concurrent healthy statvfs (~50ms) + health check on the SAME path must wait
        //     cleanly and report Healthy (`is_mount_dead_async == false`), NEVER false Dead!
        let concurrent_path = root.join("healthy-concurrent");
        std::fs::create_dir_all(&concurrent_path).unwrap();
        let cp1 = concurrent_path.clone();
        let slow_statvfs = tokio::spawn(async move {
            let p_clone = cp1.clone();
            run_blocking_statvfs(
                move || {
                    std::thread::sleep(Duration::from_millis(50));
                    statvfs_path(&p_clone)
                },
                &cp1,
                Duration::from_secs(2),
            )
            .await
        });
        // Give `slow_statvfs` a brief head start so it holds the in-flight entry for `concurrent_path`.
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(
            !is_mount_dead_async(&concurrent_path).await,
            "F-P1-16: concurrent healthy statvfs must NOT cause is_mount_dead_async to return true"
        );
        assert!(
            is_mount_healthy_async(&concurrent_path).await,
            "F-P1-16: concurrent healthy probe must wait and return Healthy"
        );
        assert!(slow_statvfs.await.unwrap().is_ok());

        // (b) Simulate a truly wedged FUSE mount (> timeout): bounded timeout marks `wedged = true`
        //     and returns `MountHealth::Dead(ETIMEDOUT)`, and subsequent probes fail fast without
        //     spawning another OS thread (`F-P1-16`)!
        let wedged_health_path = root.join("wedged-health");
        let wedged_calls = Arc::new(AtomicU64::new(0));
        let wc1 = Arc::clone(&wedged_calls);
        let started = std::time::Instant::now();
        let health = run_blocking_health_probe(
            &wedged_health_path,
            move || {
                wc1.fetch_add(1, Ordering::SeqCst);
                std::thread::sleep(Duration::from_millis(300));
                MountHealth::Healthy
            },
            Duration::from_millis(40),
        )
        .await;
        assert_eq!(health, MountHealth::Dead(libc::ETIMEDOUT));
        assert!(started.elapsed() < Duration::from_millis(200));
        assert_eq!(wedged_calls.load(Ordering::SeqCst), 1);

        // Second probe on the same wedged path (even with a 5s timeout) MUST return
        // `Dead(ETIMEDOUT)` instantaneously without executing its closure!
        let wc2 = Arc::clone(&wedged_calls);
        let dedup_started = std::time::Instant::now();
        let dedup_health = run_blocking_health_probe(
            &wedged_health_path,
            move || {
                wc2.fetch_add(1, Ordering::SeqCst);
                MountHealth::Healthy
            },
            Duration::from_secs(5),
        )
        .await;
        assert_eq!(dedup_health, MountHealth::Dead(libc::ETIMEDOUT));
        assert!(
            dedup_started.elapsed() < Duration::from_millis(50),
            "F-P1-16: duplicate probe on wedged path must fail immediately without waiting"
        );
        assert_eq!(
            wedged_calls.load(Ordering::SeqCst),
            1,
            "F-P1-16: duplicate probe on wedged path must NOT spawn another blocking thread"
        );

        // Concurrent statvfs on the SAME wedged path must also deduplicate immediately!
        let stat_dedup_err = match run_blocking_statvfs(
            || Err(internal("should not run")),
            &wedged_health_path,
            Duration::from_secs(5),
        )
        .await
        {
            Ok(_) => panic!("expected deduped deadline_exceeded"),
            Err(e) => e,
        };
        assert_eq!(stat_dedup_err.code(), tonic::Code::DeadlineExceeded);

        // (c) Global semaphore exhaustion from *other* unrelated wedged mounts MUST return
        //     `MountHealth::OtherError(EAGAIN)` (`!matches!(..., Dead(_))`), NEVER `Dead`!
        let small_sem = Arc::new(tokio::sync::Semaphore::new(2));
        let _p1 = Arc::clone(&small_sem).try_acquire_owned().unwrap();
        let _p2 = Arc::clone(&small_sem).try_acquire_owned().unwrap();
        let healthy_unprobed = root.join("unprobed-healthy-under-saturation");
        let sat_health = run_blocking_health_probe_with_sem(
            &healthy_unprobed,
            || MountHealth::Healthy,
            Duration::from_millis(30),
            &small_sem,
        )
        .await;
        assert_eq!(
            sat_health,
            MountHealth::OtherError(libc::EAGAIN),
            "F-P1-16: semaphore saturation must return OtherError(EAGAIN), NEVER Dead"
        );
        assert!(!matches!(sat_health, MountHealth::Dead(_)));
        drop((_p1, _p2));

        // Simulate a hung `statvfs` on a distinct path: bounded timeout returns DeadlineExceeded!
        let wedged_stat_path = root.join("wedged-statvfs");
        let started = std::time::Instant::now();
        let stat_err = match run_blocking_statvfs(
            || {
                std::thread::sleep(Duration::from_millis(250));
                Err(internal("unreachable"))
            },
            &wedged_stat_path,
            Duration::from_millis(40),
        )
        .await
        {
            Ok(_) => panic!("expected statvfs timeout error"),
            Err(e) => e,
        };
        assert_eq!(stat_err.code(), tonic::Code::DeadlineExceeded);
        assert!(started.elapsed() < Duration::from_millis(200));

        // Wait for the simulated wedged syscalls to return and verify path lock releases cleanly.
        tokio::time::sleep(Duration::from_millis(320)).await;
        let recovered = run_blocking_health_probe(
            &wedged_health_path,
            || MountHealth::Healthy,
            Duration::from_secs(1),
        )
        .await;
        assert_eq!(recovered, MountHealth::Healthy);

        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn f_p1_17_restart_mountinfo_adoption_reconstructs_shared_mount_id_and_staged_paths() {
        let root = std::env::temp_dir().join(format!(
            "dtfs-csi-fp1-17-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).unwrap();
        let state_file = root.join("registry.json");
        let shared_root = Path::new("/var/lib/dtfs/shared");
        let cache_root = Path::new("/var/lib/dtfs/csi-cache");

        let mountinfo = "\
101 28 0:150 / /var/lib/dtfs/shared/fuse-default-aabbccddeeff rw,relatime shared:40 - fuse.dtfs dtfs rw
102 28 0:150 /vol-surviving1 /var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-a/globalmount rw,relatime shared:40 - fuse.dtfs dtfs rw
103 28 0:150 /vol-surviving1 /var/lib/kubelet/pods/pod-uid-1/volumes/kubernetes.io~csi/pv-a/mount rw,relatime shared:40 - fuse.dtfs dtfs rw
104 28 0:150 /vol-surviving2 /var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-b/globalmount rw,relatime shared:40 - fuse.dtfs dtfs rw
105 28 0:150 /vol-surviving1 /var/lib/kubelet/pods/pod-uid-1/volume-subpaths/pv-a/c/0 rw,relatime shared:40 - fuse.dtfs dtfs rw
106 28 0:150 /vol-surviving1 /mnt/manual-bind-outside-kubelet rw,relatime shared:40 - fuse.dtfs dtfs rw
";

        // Verify exact kubelet publish-path classification (pods/<uid>/volumes & volume-subpaths
        // only — NOT arbitrary ancestor `pods` + later `volumes` or staging paths).
        assert!(is_kubelet_publish_path(
            "/var/lib/kubelet/pods/pod-uid-1/volumes/kubernetes.io~csi/pv-a/mount"
        ));
        assert!(is_kubelet_publish_path(
            "/data/kubelet/pods/pod-uid-1/volume-subpaths/pv-a/c/0"
        ));
        assert!(!is_kubelet_publish_path(
            "/data/pods/team-a/plugins/kubernetes.io/csi/csi.dtfs.io/pv-a/globalmount"
        ));
        assert!(!is_kubelet_publish_path(
            "/mnt/pods/cluster-a/nested/volumes/not-a-pod-uid"
        ));

        // 1. Completely empty state.json after restart: must adopt shared mount + ONLY the two
        //    staging paths (excluding kubelet pod publish/subpath mounts AND arbitrary non-staging binds!).
        let mut state = Registry::default();
        // Pre-populate one incomplete stage record with `shared_mount_id: None` to verify backfill.
        state.mounts.insert(
            "/var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-a/globalmount".into(),
            MountRecord {
                driver: "fuse".into(),
                parameters: BTreeMap::new(),
                volume_id: "vol-surviving1".into(),
                source: "/volumes/vol-surviving1".into(),
                readonly: false,
                kind: "stage".into(),
                shared_mount_id: None,
            },
        );

        assert!(reconcile_shared_mounts_from_mountinfo_text(
            &mut state,
            shared_root,
            cache_root,
            &state_file,
            mountinfo,
        ));

        let mid = "fuse-default-aabbccddeeff";
        let shared_rec = state
            .shared_mounts
            .get(mid)
            .expect("F-P1-17: shared mount must be adopted from mountinfo");
        assert_eq!(shared_rec.dev_id, "0:150");
        assert_eq!(shared_rec.staged_paths.len(), 2);
        assert_eq!(
            shared_rec
                .staged_paths
                .get("/var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-a/globalmount")
                .map(String::as_str),
            Some("vol-surviving1")
        );
        assert_eq!(
            shared_rec
                .staged_paths
                .get("/var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-b/globalmount")
                .map(String::as_str),
            Some("vol-surviving2")
        );
        assert!(
            !shared_rec
                .staged_paths
                .contains_key("/var/lib/kubelet/pods/pod-uid-1/volumes/kubernetes.io~csi/pv-a/mount"),
            "kubelet pod publish mount must NOT pollute shared_rec.staged_paths"
        );
        assert!(
            !shared_rec
                .staged_paths
                .contains_key("/var/lib/kubelet/pods/pod-uid-1/volume-subpaths/pv-a/c/0"),
            "kubelet volume-subpaths mount must NOT pollute shared_rec.staged_paths"
        );
        assert!(
            !shared_rec
                .staged_paths
                .contains_key("/mnt/manual-bind-outside-kubelet"),
            "arbitrary non-staging bind mount must NOT pollute shared_rec.staged_paths"
        );
        assert_eq!(
            state
                .mounts
                .get("/var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-a/globalmount")
                .and_then(|m| m.shared_mount_id.as_deref()),
            Some(mid),
            "F-P1-17: existing stage record must have shared_mount_id reconstructed"
        );

        // 2. Runtime adoption for a newly discovered stage path matches `mid` and preserves
        //    existing surviving staged_paths so unstaging one PVC never tears down underneath pods.
        let stage_entry_b = mount_entry_from_text(
            mountinfo,
            Path::new("/var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-b/globalmount"),
        )
        .unwrap()
        .unwrap();
        let matched = adopt_shared_mount_for_stage(
            &mut state,
            shared_root,
            cache_root,
            &state_file,
            mountinfo,
            &stage_entry_b,
            "/var/lib/kubelet/plugins/kubernetes.io/csi/csi.dtfs.io/pv-b/globalmount",
            "vol-surviving2",
        );
        assert_eq!(matched.as_deref(), Some(mid));
        assert_eq!(state.shared_mounts[mid].staged_paths.len(), 2);

        // 3. `with_default_cache_root` updates adopted shared-mount default cache paths even if
        //    called AFTER `with_shared_mount_root`.
        let driver = test_driver("fp1-17-cache-root-order")
            .with_shared_mount_root(PathBuf::from("/var/lib/dtfs/shared"))
            .unwrap();
        {
            let mut s = driver.state.try_lock().unwrap();
            let mut adopted = state.shared_mounts[mid].clone();
            adopted.cache_path = driver
                .default_cache_root
                .join(mid)
                .to_string_lossy()
                .into_owned();
            s.shared_mounts.insert(mid.to_owned(), adopted);
            driver.persist(&s).unwrap();
        }
        let custom_cache_root = PathBuf::from("/data/custom-dtfs-cache");
        let driver = driver
            .with_default_cache_root(custom_cache_root.clone())
            .unwrap();
        let s = driver.state.try_lock().unwrap();
        assert_eq!(
            s.shared_mounts[mid].cache_path,
            custom_cache_root.join(mid).to_string_lossy()
        );

        let _ = std::fs::remove_dir_all(&root);
    }
}
