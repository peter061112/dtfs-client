mod kernel;
#[cfg(target_os = "linux")]
mod range;
mod usage;
use dtfs_client::{
    Client, Config, Error, LocalDiskCacheConfig, Result, RpcRetry, MAX_IDEMPOTENT_RETRIES, MAX_IO,
};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env,
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::Path,
    time::{Duration, SystemTime, UNIX_EPOCH},
};
const USAGE: &str = "DTFS\n\
  dtfs range collapse|insert PATH OFFSET LENGTH (Linux, bytes, exclusive access required)\n\
  dtfs login [--endpoint URL] [--prefix /p] [--readonly] [--ttl 30d] [--token-out FILE] [--oidc-issuer URL]\n\
  dtfs logout [--endpoint URL]\n\
  dtfs whoami [--endpoint URL] [--token-file FILE]\n\
  dtfs token create [--prefix /p] [--readonly] [--ttl 30d] [--name NAME] [--token-out FILE]\n\
  dtfs token list | token revoke TOKEN_ID\n\
  dtfs local-mount MOUNTPOINT [--driver fuse|kernel] [--local-server-lib PATH] [--local-server-sha256 HEX] [--allow-unverified-local-lib]\n\
      [--cache-dir PATH] [--bos-config PATH] [--local-backend PATH] [--local-admin-socket PATH]\n\
      [--max-rss-bytes N] [--max-read-iops N] [--max-write-iops N] [--max-meta-iops N] [--max-read-bps N] [--max-write-bps N] [--quota-bytes N] [--quota-files N]\n\
  dtfs mount MOUNTPOINT [--root /] [--driver fuse|kernel] [--auth token|device|anonymous] [--local-server] [--max-entries N] [--allow-other true|false]\n\
      [--clean-page-target-bytes N]\n\
      [--fuse-engine auto|v2|legacy] [--direct-bos true|false] [--data-plane auto|embedded|clientd|legacy] [--clientd-addr IP:PORT]\n\
      [--cache-dir PATH] [--ram-write-bytes N] [--ram-read-bytes N] [--disk-cache-bytes N] [--pack-target-bytes N] [--flush-interval-ms N] [--flush-dirty-bytes N]\n\
      [--bos-max-concurrency N] [--bos-access-key-env VAR] [--bos-secret-key-env VAR] [--fuse-workers N] [--fuse-max-background N] [--fuse-writeback true|false]\n\
      [--fuse-splice auto|on|off|true|false] [--fuse-passthrough auto|on|off|true|false] [--fuse-io-uring auto|on|off|true|false] [--fuse-exclusive-positive-cache true|false] [--fuse-request-timeout N] [--metrics-listen IP:PORT] [--coherence-endpoint URL|off] [--coherence-lease-ttl-secs N] [--read-only true|false]\n\
      [--statfs-usage global|mount_root|path] [--max-rss-bytes N] [--max-dirty-bytes N] [--max-spill-bytes N] [--max-cached-inodes N] [--max-open-files N]\n\
      [--max-read-iops N] [--max-write-iops N] [--max-meta-iops N] [--max-read-bps N] [--max-write-bps N] [--quota-bytes N] [--quota-files N]\n\
      [--cache-profile compat|isolated-cache|isolated-writeback] [--metadata-ttl-ms N] [--rpc-endpoint HOST:PORT] [--rpc-concurrency N] [--data-transport raw-http|raw-batch-http|raw-rw-batch-http|peer-http|peer-write-http|peer-batch-http|peer-write-batch-http|peer-write-rw-batch-http|peer-page-write-rw-batch-http]\n\
      [--peer-page-reads true|false] [--peer-page-pack-coalescing true|false] [--writeback-max-background N] [--writeback-queue-bytes N]\n\
  dtfs unmount MOUNTPOINT [--lazy [true|false]]\n\
  dtfs stat PATH | ls PATH | mkdir PATH | rm PATH | rmdir PATH\n\
  dtfs df [PATH] [--store true|false] [--stats-file FILE] [--kernel-server IPv4:port --token-file FILE]\n\
  dtfs du PATH [--refresh true|false] [--wait-ms N] [--walk true|false] [--kernel-server IPv4:port --token-file FILE]\n\
  dtfs put LOCAL REMOTE | get REMOTE LOCAL\n\
  dtfs tree-hash PATH [--parallel N]\n\
  dtfs clone SOURCE TARGET | rename SOURCE TARGET\n\
  dtfs snapshot create PATH NAME [--local true] [--wait-ready true] [--no-upload true] [--mount MNT | --admin-socket PATH]\n\
  dtfs snapshot list [--all true] | snapshot stat NAME | snapshot delete NAME\n\
  dtfs snapshot clone NAME TARGET [--local true] [--mount MNT | --admin-socket PATH]\n\
  dtfs snapshot upload NAME [--action start|pause|resume|retry] [--mount MNT | --admin-socket PATH]\n\
  dtfs acl get PATH | acl set PATH JSON_FILE\n\
  dtfs sync PATH | status | refresh | cache stats | doctor | contract --mount PATH [--json true]\n\
Global: --endpoint URL[,URL] --token-file FILE --cache-bytes N --cache-percent N --max-inflight N\n\
        --read-bps N --write-bps N --timeout-seconds N\n\
        --cache-disk PATH [--cache-disk-bytes N] [--cache-disk-percent 1..90] [--cache-disk-block-bytes N] [--cache-disk-min-free-bytes N] [--cache-disk-verify true|false] [--cache-disk-dirty-bytes N] [--cache-disk-meta-bytes N]\n\
For legacy FUSE, --cache-disk enables the client-local ephemeral-disk read cache under PATH (absolute; put it on the node's elastic ephemeral disk / local NVMe). The effective budget is the smaller of --cache-disk-bytes (0 derives) and --cache-disk-percent of the backing filesystem total (default 50); LRU entries are evicted to stay inside it and --cache-disk-min-free-bytes (default 1 GiB) is kept free for the rest of the node. The tier caches immutable verified chunks only, is rebuilt by scanning on restart, and never sits on a write's return path: direct-I/O (O_DIRECT-class) operations bypass it entirely. On peer read-plan transports a verified hit serves the planned extent from disk and skips the peer data request (the authority read_plan RPC still runs; it is where the content digest comes from; default authority byte transports have no chunk identity and are unaffected). Disk errors or a full disk degrade to a cache miss, never to an IO error. --cache-disk-dirty-bytes N (default 0 = off) additionally enables isolated-writeback dirty staging under PATH/dirty: acknowledged-but-unsent bytes may move there asynchronously, raising the capacity ceiling to memory budget + N. Staging is volatile and never persistence: fsync still completes the server durable barrier, close/publish still wait for server receipt, a client crash loses staged bytes within the existing volatile window, and a remount discards the staging directory without replay. --cache-disk-meta-bytes N (default 0 = off) adds a session-scoped directory-snapshot second tier under PATH/meta for isolated mounts: entries keep the ORIGINAL reply TTL deadline (never extended), local namespace mutations delete the affected snapshots immediately, only complete listings are stored (so a negative lookup is a real TTL answer), a remount discards the namespace, and the capacity is independent of dirty staging.\n\
Kernel --cache-disk-dirty-bytes N requires --cache-disk PATH, --exclusive true and a writable mount. Load dtfs.ko with cache_disk_enable=1 and pre-create the local directory. Omit the option to inherit the module setting, use 0 to disable staging, or request 4096..1099511627776 bytes (capped by disk capacity). Staging is volatile and does not change --fsync.\n\
Kernel mount additionally requires --kernel-server IPv4:port and --token-file FILE; it talks DTF1 directly and does not contact the HTTP control plane, so --endpoint is only needed when --root PATH must be resolved to an inode. --root-ino N mounts server inode N directly (default 1, the server root) and is an alternative to --root. --rpc-slots N bounds requests (default 32, max 64), --cache-bytes N is the SINGLE client memory cap (page cache incl. dirty+read pages, transport buffers and the dedup cache together never exceed it; absolute bytes or omitted in favour of --cache-percent N, default 10% of node RAM) and --sock-buf-bytes N sets the per-socket buffer (default 4 MiB) and --dirty-age-ms N sets the writeback target age (default 1000, range 100..=10000). --meta-batch true|false (default true) is the META_BATCH(op35) regression switch: false makes CLOSE/SETATTR go out one op per round trip even when the server grants the capability; it fixes at mount time and mount options then show meta_batch=off.\n\
Kernel-only --clean-page-target-bytes N sets a soft target for low-priority background reclaim of synchronized clean pages from closed, unmapped files. Use a multiple of 4096 up to the mount cache budget. Zero or omission disables this option.\n\
--report-fstype ext4|xfs|btrfs is an explicit, off-by-default compatibility option: statfs then reports that backing filesystem magic (plus a stable f_fsid) so consumers that gate on f_type accept the mount; without it statfs reports the DTFS magic.\n\
--gds-ext4-dir PATH enables read-only GDS snapshots for immutable datasets with --driver kernel. Use a dedicated root-owned 0700 directory on writable ext4. Implies --read-only true and --report-fstype ext4. Remount to refresh snapshots.\n\
--fsync memory is the DTFS tmp-fs speed mode: it must match the server's fsync=memory policy; the client flushes dirty pages through WRITE frames and skips the extra FSYNC barrier RPC. durable (default) keeps the checkpoint barrier.\n\
--exclusive true claims the mount root exclusively (a second client on an intersecting root gets EBUSY); the FUSE driver requires --cache-profile=isolated-writeback.\n\
The client cache budget defaults to 10% of node memory (--cache-percent, capped by an explicit --cache-bytes); read cache, batch frames and the writeback queue all reserve from it.\n\
FUSE metadata/control uses the protobuf gRPC transport (--rpc-endpoint, default 127.0.0.1:7921) with --rpc-concurrency parallel RPCs (default 32) over --rpc-connections pooled connections (default 4); file data uses the raw binary endpoints and --data-transport=json is rejected.\n\
--writeback-max-background applies to isolated-writeback FUSE mounts with a batch transport. Use 1..=64, up to --max-inflight.\n\
--writeback-queue-bytes N (isolated-writeback FUSE mounts; default 64 MiB) replaces the derived writeback budget min(64 MiB, max(4 MiB, client cache/8)) with an explicit local unsent-bytes cap, clamped to 1..=256 MiB. The client memory budget still bounds the effective queue, and the DTFS_FUSE_STATS line reports it as queue_bytes_cap (the B10 overlay harness reads that key).\n\
--prefetch true|false (default true) enables mount-time prefetch: bounded directory snapshots for fast ls plus recently-hot file blobs pushed into a local landing cache. --prefetch-meta-ttl-ms N (default 2000, max 2000) bounds the directory snapshot, --prefetch-wait-ms N (default 1500) bounds how long mount waits for the metadata phase, --prefetch-timeout-ms N (default 30000) bounds the background stream, --prefetch-max-blob-bytes/--prefetch-max-file-bytes bound the pushed payload, and --prefetch-cache-bytes N caps the landing cache (0 = cache_bytes/8, at most 64 MiB). Prefetch never fails a mount.\n\
--snap-admin off|auto|PATH (mount) enables the local-first snapshot control socket: `auto` derives /run/dtfs/snap-<hash>.sock from the mountpoint, and `snapshot ... --local true` (create/clone) plus `snapshot upload/delete` talk to that socket. Snapshot create under --local captures the mount's unsent writeback bytes as whole 1MiB chunks, freezes the server metadata root, returns immediately, and uploads asynchronously with server-enforced progress throttling; clones of a pending snapshot are readable on this node before the upload finishes. `snapshot stat/list` work from any node (server registry); `snapshot create --wait-ready true` is the server-only synchronous variant. Local snapshot control resolves deterministically: an explicit --admin-socket wins, else --mount (a fuse.dtfs mount running with --snap-admin auto derives its socket), else for create/clone the DTFS mount containing the canonicalized PATH, else the only DTFS mount on this node; ambiguity, a missing socket, or a --mount that is not a live DTFS mount are refused with an explicit message instead of a bare ENOENT. A kernel (--driver kernel) dtfs mount has no admin socket: `snapshot create/clone --local true` refuses and names the kernel /proc control route /proc/dtfs-<mount_id>/snapshots (read to list; write one command per line: create <name> <path>, clone <name> <target>, delete <name>).\n\
--allow-weakened-fsync true lets a FUSE mount proceed against a server whose fsync=memory policy weakens the profile's durable barrier (default: refuse with a message naming the weakened durability). `dtfs contract --mount PATH` prints the effective mount contract the daemon publishes at /run/dtfs/contract-<hash>.json (driver, fsync, claim, cache profile, write-ack point, server policy, interfaces); `--json true` (or a bare `--json`) emits a normalized document with stable keys — driver, mountpoint, root, fsync, cache_profile, claim, exclusive, write_ack, server_fsync, interfaces, contract_path — for gate consumption, refusing EPROTO when a required semantic field is absent. /proc/self/mountinfo cannot carry arbitrary FUSE options because libfuse3 rejects unrecognised -o options at session creation.\n\
Rate values are bits/second; zero pauses transfers. FUSE runs in foreground; kernel mount exits after success.\n\
Idempotent queries (stat, ls, read, du, df, acl get, snapshot list/stat, status) reconnect and resend after a transport reset (ECONNRESET/EPIPE/ETIMEDOUT/ENOTCONN/EHOSTUNREACH/ENETUNREACH/ECONNREFUSED) within the --timeout-seconds budget, at most 2 retries; namespace mutations are never retried.\n";
struct Args {
    words: Vec<String>,
    options: HashMap<String, String>,
}
impl Args {
    fn parse(input: impl Iterator<Item = String>) -> Result<Self> {
        let mut words = Vec::new();
        let mut options = HashMap::new();
        let mut args = input.peekable();
        while let Some(arg) = args.next() {
            if arg == "--help" || arg == "-h" {
                words = vec!["help".into()];
                break;
            }
            if arg == "--version" || arg == "-V" {
                words = vec!["version".into()];
                break;
            }
            if let Some(option) = arg.strip_prefix("--") {
                let (key, inline) = match option.split_once('=') {
                    Some((key, value)) => (key, Some(value.to_owned())),
                    None => (option, None),
                };
                if ![
                    "endpoint",
                    "server",
                    "kernel-server",
                    "kernel-data-server",
                    "rpc-slots",
                    "read-only",
                    "allow-other",
                    "token-file",
                    "cache-bytes",
                    "cache-profile",
                    "metadata-ttl-ms",
                    "data-transport",
                    "peer-page-reads",
                    "peer-page-pack-coalescing",
                    "writeback-max-background",
                    "writeback-queue-bytes",
                    "max-inflight",
                    "read-bps",
                    "write-bps",
                    "timeout-seconds",
                    "root",
                    "root-ino",
                    "driver",
                    "max-entries",
                    "exclusive",
                    "local-meta",
                    "sock-buf-bytes",
                    "dirty-age-ms",
                    "clean-page-target-bytes",
                    "meta-batch",
                    "report-fstype",
                    "gds-ext4-dir",
                    "statfs-usage",
                    "fsync",
                    "rpc-endpoint",
                    "rpc-concurrency",
                    "rpc-connections",
                    "writeback-flush-ms",
                    "cache-percent",
                    "cache-disk",
                    "cache-disk-bytes",
                    "cache-disk-percent",
                    "cache-disk-block-bytes",
                    "cache-disk-min-free-bytes",
                    "cache-disk-verify",
                    "cache-disk-dirty-bytes",
                    "cache-disk-meta-bytes",
                    "prefetch",
                    "prefetch-meta-ttl-ms",
                    "prefetch-wait-ms",
                    "prefetch-timeout-ms",
                    "prefetch-max-blob-bytes",
                    "prefetch-max-file-bytes",
                    "prefetch-cache-bytes",
                    "snap-admin",
                    "admin-socket",
                    "allow-weakened-fsync",
                    "local",
                    "wait-ready",
                    "all",
                    "mount",
                    "action",
                    "json",
                    "no-upload",
                    "parallel",
                    "refresh",
                    "wait-ms",
                    "walk",
                    "store",
                    "stats-file",
                    "fuse-engine",
                    "direct-bos",
                    "data-plane",
                    "clientd-addr",
                    "cache-dir",
                    "ram-write-bytes",
                    "ram-read-bytes",
                    "disk-cache-bytes",
                    "pack-target-bytes",
                    "flush-interval-ms",
                    "flush-dirty-bytes",
                    "bos-max-concurrency",
                    "bos-pool-idle-per-host",
                    "bos-access-key-env",
                    "bos-secret-key-env",
                    "fuse-workers",
                    "fuse-max-background",
                    "fuse-writeback",
                    "fuse-splice",
                    "fuse-passthrough",
                    "fuse-io-uring",
                    "fuse-exclusive-positive-cache",
                    "fuse-request-timeout",
                    "metrics-listen",
                    "coherence-endpoint",
                    "coherence-lease-ttl-secs",
                    "lazy",
                    // v0.3.0 auth / device-flow / PAT flags
                    "prefix",
                    "readonly",
                    "ttl",
                    "token-out",
                    "oidc-issuer",
                    "auth",
                    "token-id",
                    "name",
                    // v0.3.0 standalone local-server & hard-limits / QoS / quota flags
                    "local-server",
                    "local-server-lib",
                    "local-server-sha256",
                    "allow-unverified-local-lib",
                    "bos-config",
                    "local-backend",
                    "local-admin-socket",
                    "max-rss-bytes",
                    "max-dirty-bytes",
                    "max-spill-bytes",
                    "max-cached-inodes",
                    "max-open-files",
                    "max-read-iops",
                    "max-write-iops",
                    "max-meta-iops",
                    "max-read-bps",
                    "max-write-bps",
                    "quota-bytes",
                    "quota-files",
                ]
                .contains(&key)
                {
                    return Err(Error::new(libc::EINVAL, format!("unknown option --{key}")));
                }
                let value = if let Some(value) = inline {
                    value
                } else if key == "json" {
                    // `dtfs contract ... --json` is a switch when nothing
                    // value-shaped follows (end of line or another option);
                    // a following plain token binds as the value so a typo
                    // fails the boolean validation instead of being ignored.
                    match args.peek().map(String::as_str) {
                        None => "true".to_owned(),
                        Some(next) if next.starts_with("--") => "true".to_owned(),
                        Some(_) => args.next().unwrap_or_else(|| "true".to_owned()),
                    }
                } else if matches!(
                    key,
                    "lazy" | "readonly" | "local-server" | "allow-unverified-local-lib"
                ) {
                    // Switch flags must not consume a following positional mountpoint
                    // or subcommand argument; accept explicit `true`/`false` or bare
                    // flag (= true).
                    match args.peek().map(String::as_str) {
                        Some("true" | "false") => args.next().unwrap_or_else(|| "true".to_owned()),
                        _ => "true".to_owned(),
                    }
                } else {
                    args.next().ok_or_else(|| {
                        Error::new(libc::EINVAL, format!("missing value for --{key}"))
                    })?
                };
                if options.insert(key.to_owned(), value).is_some() {
                    return Err(Error::new(libc::EINVAL, format!("duplicate --{key}")));
                }
            } else {
                words.push(arg);
            }
        }
        if options.contains_key("endpoint") && options.contains_key("server") {
            return Err(Error::new(
                libc::EINVAL,
                "--endpoint and --server are aliases; use only one",
            ));
        }
        if let Some(server) = options.remove("server") {
            options.insert("endpoint".into(), server);
        }
        Ok(Self { words, options })
    }
    fn word(&self, n: usize) -> Result<&str> {
        self.words
            .get(n)
            .map(String::as_str)
            .ok_or_else(|| Error::new(libc::EINVAL, "missing command argument; use --help"))
    }
    fn opt(&self, k: &str, default: &str) -> String {
        self.options
            .get(k)
            .cloned()
            .unwrap_or_else(|| default.to_owned())
    }
    fn number(&self, k: &str, default: u64) -> Result<u64> {
        match self.options.get(k) {
            Some(v) => v
                .parse()
                .map_err(|_| Error::new(libc::EINVAL, format!("invalid --{k}"))),
            None => Ok(default),
        }
    }
}
/// Kernel mounts speak DTF1 directly and do not contact the HTTP control
/// plane by default: `--root-ino` names the server inode to mount (default 1,
/// the server root; 0 is rejected). `--root` is the FUSE-style path selector
/// and needs the endpoint to resolve it, so the two options are alternatives;
/// `resolve_root` is only invoked for an explicit `--root`.
fn kernel_root_ino(
    args: &Args,
    resolve_root: impl FnOnce(&str) -> Result<u64>,
) -> Result<u64> {
    let root_ino = if args.options.contains_key("root-ino") {
        if args.options.contains_key("root") {
            return Err(Error::new(
                libc::EINVAL,
                "--root-ino and --root are alternatives; use only one",
            ));
        }
        args.number("root-ino", 1)?
    } else if let Some(root) = args.options.get("root") {
        resolve_root(root)?
    } else {
        1
    };
    // A3-12: the mount data, the kernel parser (kstrtou64) and the server
    // inode space are 64-bit; the kernel server hands client-created inodes
    // out from DTFS_INO_LEASE_BASE (1 << 40). Only 0 is invalid.
    if root_ino == 0 {
        return Err(Error::new(
            libc::EINVAL,
            "--root-ino must be a positive inode number",
        ));
    }
    Ok(root_ino)
}
#[cfg(feature = "fuse")]
fn default_snap_admin_socket(mountpoint: &Path) -> std::path::PathBuf {
    dtfs_fuse::default_snap_admin_socket(mountpoint)
}

#[cfg(not(feature = "fuse"))]
fn default_snap_admin_socket(mountpoint: &Path) -> std::path::PathBuf {
    let canonical = std::fs::canonicalize(mountpoint).unwrap_or_else(|_| mountpoint.to_path_buf());
    let digest = hex::encode(Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
    std::path::PathBuf::from(format!("/run/dtfs/snap-{}.sock", &digest[..16]))
}

#[cfg(feature = "fuse")]
fn default_contract_path(mountpoint: &Path) -> std::path::PathBuf {
    dtfs_fuse::default_contract_path(mountpoint)
}

#[cfg(not(feature = "fuse"))]
fn default_contract_path(mountpoint: &Path) -> std::path::PathBuf {
    let canonical = std::fs::canonicalize(mountpoint).unwrap_or_else(|_| mountpoint.to_path_buf());
    let digest = hex::encode(Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
    std::path::PathBuf::from(format!("/run/dtfs/contract-{}.json", &digest[..16]))
}

/// Mount-time prefetch flags (2026-11-16). Defaults are the documented
/// client budgets; every flag maps 1:1 onto `MountPrefetchOptions`, whose
/// `validate` enforces the range limits (meta TTL <= 2 s, etc.).
#[cfg(feature = "fuse")]
fn fuse_prefetch_options(args: &Args) -> Result<dtfs_fuse::MountPrefetchOptions> {
    let enabled = match args.opt("prefetch", "true").as_str() {
        "true" => true,
        "false" => false,
        _ => return Err(Error::new(libc::EINVAL, "--prefetch must be true or false")),
    };
    let mut options = dtfs_fuse::MountPrefetchOptions {
        enabled,
        ..Default::default()
    };
    options.meta_ttl = Duration::from_millis(args.number("prefetch-meta-ttl-ms", 2000)?);
    options.wait = Duration::from_millis(args.number("prefetch-wait-ms", 1500)?);
    options.timeout = Duration::from_millis(args.number("prefetch-timeout-ms", 30000)?);
    options.max_blob_bytes = args.number("prefetch-max-blob-bytes", 32 << 20)?;
    options.max_file_bytes = args.number("prefetch-max-file-bytes", 4 << 20)?;
    options.cache_bytes = checked_usize(args.number("prefetch-cache-bytes", 0)?)?;
    options.validate()?;
    Ok(options)
}

#[cfg(feature = "fuse")]
fn fuse_cache_profile(args: &Args) -> Result<dtfs_fuse::CacheProfile> {
    match args.opt("cache-profile", "compat").as_str() {
        "compat" => {
            // Compat keeps stateless metadata (every reply revalidates), so
            // there is no metadata cache for a TTL to bound. Accept the flag
            // anyway — a uniform mount call set (the A01 gate mounts compat
            // and isolated-writeback with the same flags) must not have to
            // special-case compat — but say that it has no effect instead of
            // dropping it silently.
            if args.options.contains_key("metadata-ttl-ms") {
                let ttl_ms = args.number("metadata-ttl-ms", 1000)?;
                if !(1..=2000).contains(&ttl_ms) {
                    return Err(Error::new(
                        libc::EINVAL,
                        "--metadata-ttl-ms must be 1..=2000",
                    ));
                }
                eprintln!(
                    "dtfs: --metadata-ttl-ms has no effect with --cache-profile=compat \
                     (compat keeps no metadata cache; use isolated-cache to bound the TTL)"
                );
            }
            Ok(dtfs_fuse::CacheProfile::Compat)
        }
        profile @ ("isolated-cache" | "isolated-writeback") => {
            let root = args.opt("root", "/");
            let valid_workspace = root.strip_prefix('/').is_some_and(|relative| {
                relative
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | ".."))
            });
            if !valid_workspace {
                return Err(Error::new(
                    libc::EINVAL,
                    "isolated cache profiles require a dedicated non-root --root directory",
                ));
            }
            let ttl_ms = args.number("metadata-ttl-ms", 1000)?;
            if !(1..=2000).contains(&ttl_ms) {
                return Err(Error::new(
                    libc::EINVAL,
                    "--metadata-ttl-ms must be 1..=2000",
                ));
            }
            let metadata_ttl = Duration::from_millis(ttl_ms);
            Ok(if profile == "isolated-writeback" {
                dtfs_fuse::CacheProfile::IsolatedWriteback { metadata_ttl }
            } else {
                dtfs_fuse::CacheProfile::IsolatedCache { metadata_ttl }
            })
        }
        _ => Err(Error::new(libc::EINVAL, "unknown FUSE cache profile")),
    }
}

/// Per-mount nonzero identity for the exclusive-claim wire, in the same style
/// as the native mount_id. `/dev/urandom` is preferred; the fallback mixes
/// wall clock and pid, and the low bit is always set.
#[cfg(feature = "fuse")]
fn mount_claim_id() -> u64 {
    let mut bytes = [0u8; 8];
    if let Ok(mut random) = File::open("/dev/urandom") {
        if random.read_exact(&mut bytes).is_ok() {
            let id = u64::from_ne_bytes(bytes);
            if id != 0 {
                return id;
            }
        }
    }
    let mixed = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_nanos() as u64)
        .unwrap_or(0)
        ^ (std::process::id() as u64) << 32;
    mixed | 1
}

/// `--exclusive true` is only meaningful for an exclusive-writeback FUSE
/// mount; the returned identity is sent with claim, renewal and release.
#[cfg(feature = "fuse")]
fn fuse_claim_mount(profile: dtfs_fuse::CacheProfile, exclusive: bool) -> Result<Option<u64>> {
    if !exclusive {
        return Ok(None);
    }
    if !matches!(profile, dtfs_fuse::CacheProfile::IsolatedWriteback { .. }) {
        return Err(Error::new(
            libc::EINVAL,
            "--exclusive requires --cache-profile=isolated-writeback",
        ));
    }
    Ok(Some(mount_claim_id()))
}

#[cfg(feature = "fuse")]
fn fuse_writeback_background(
    args: &Args,
    raw_read_batch: bool,
    max_inflight: usize,
) -> Result<Option<u16>> {
    let Some(value) = args.options.get("writeback-max-background") else {
        return Ok(None);
    };
    if !raw_read_batch
        || !matches!(
            fuse_cache_profile(args)?,
            dtfs_fuse::CacheProfile::IsolatedWriteback { .. }
        )
    {
        return Err(Error::new(
            libc::EINVAL,
            "--writeback-max-background requires an isolated-writeback FUSE mount with a batch transport",
        ));
    }
    let background = value
        .parse::<u16>()
        .ok()
        .filter(|n| (1..=64).contains(n) && value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| Error::new(libc::EINVAL, "--writeback-max-background must be 1..=64"))?;
    if usize::from(background) > max_inflight {
        return Err(Error::new(
            libc::EINVAL,
            "--writeback-max-background must not exceed --max-inflight",
        ));
    }
    Ok(Some(background))
}

fn ioerror(e: std::io::Error) -> Error {
    Error::new(e.raw_os_error().unwrap_or(libc::EIO), e.to_string())
}
fn bool_option(args: &Args, key: &str) -> Result<bool> {
    bool_option_default(args, key, false)
}
fn bool_option_default(args: &Args, key: &str, default: bool) -> Result<bool> {
    match args.options.get(key).map(String::as_str) {
        None => Ok(default),
        Some("true") => Ok(true),
        Some("false") => Ok(false),
        Some(_) => Err(Error::new(
            libc::EINVAL,
            format!("--{key} must be true or false"),
        )),
    }
}
fn tri_state_bool_option(args: &Args, key: &str, default: bool) -> Result<bool> {
    match args.options.get(key).map(String::as_str) {
        None | Some("auto") => Ok(default),
        Some("on" | "true") => Ok(true),
        Some("off" | "false") => Ok(false),
        Some(_) => Err(Error::new(
            libc::EINVAL,
            format!("--{key} must be auto, on, off, true, or false"),
        )),
    }
}

const FUSE_V2_ALL_OPTIONS: &[&str] = &[
    "fuse-engine",
    "direct-bos",
    "data-plane",
    "clientd-addr",
    "cache-dir",
    "ram-write-bytes",
    "ram-read-bytes",
    "disk-cache-bytes",
    "pack-target-bytes",
    "flush-interval-ms",
    "flush-dirty-bytes",
    "bos-max-concurrency",
    "bos-pool-idle-per-host",
    "bos-access-key-env",
    "bos-secret-key-env",
    "fuse-workers",
    "fuse-max-background",
    "fuse-writeback",
    "fuse-splice",
    "fuse-passthrough",
    "fuse-exclusive-positive-cache",
    "fuse-io-uring",
    "fuse-request-timeout",
    "metrics-listen",
    "coherence-endpoint",
    "coherence-lease-ttl-secs",
];

const FUSE_V2_TRIGGER_OPTIONS: &[&str] = &[
    "cache-dir",
    "metrics-listen",
    "coherence-endpoint",
    "coherence-lease-ttl-secs",
    "fuse-workers",
    "fuse-max-background",
    "fuse-writeback",
    "fuse-passthrough",
    "fuse-exclusive-positive-cache",
    "fuse-io-uring",
    "fuse-splice",
    "fuse-request-timeout",
    "clientd-addr",
    "ram-write-bytes",
    "ram-read-bytes",
    "disk-cache-bytes",
    "pack-target-bytes",
    "flush-interval-ms",
    "flush-dirty-bytes",
    "bos-max-concurrency",
    "bos-pool-idle-per-host",
    "bos-access-key-env",
    "bos-secret-key-env",
];

#[cfg(feature = "fuse")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum FuseEngineHint {
    Auto,
    ExplicitLegacy,
    ExplicitV2(dtfs_fuse::v2::data_plane::DataPlaneMode),
}

#[cfg(feature = "fuse")]
#[derive(Debug, Clone, PartialEq, Eq)]
enum SelectedFuseEngine {
    Legacy,
    V2(dtfs_fuse::v2::data_plane::DataPlaneMode),
}

#[cfg(feature = "fuse")]
fn parse_fuse_engine_hint(args: &Args) -> Result<FuseEngineHint> {
    let fuse_engine = match args.opt("fuse-engine", "auto").as_str() {
        "auto" => "auto",
        "v2" => "v2",
        "legacy" => "legacy",
        _ => {
            return Err(Error::new(
                libc::EINVAL,
                "--fuse-engine must be auto, v2, or legacy",
            ))
        }
    };
    let direct_bos = match args.options.get("direct-bos").map(String::as_str) {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(_) => {
            return Err(Error::new(
                libc::EINVAL,
                "--direct-bos must be true or false",
            ))
        }
    };
    let data_plane = match args.opt("data-plane", "auto").as_str() {
        "auto" => "auto",
        "embedded" => "embedded",
        "clientd" => "clientd",
        "legacy" => "legacy",
        _ => {
            return Err(Error::new(
                libc::EINVAL,
                "--data-plane must be auto, embedded, clientd, or legacy",
            ))
        }
    };
    let clientd_addr = match args.options.get("clientd-addr") {
        None => None,
        Some(raw) => Some(raw.parse::<std::net::SocketAddr>().map_err(|_| {
            Error::new(libc::EINVAL, "--clientd-addr must be a valid IP:port")
        })?),
    };
    let local_server_requested = bool_option(args, "local-server")?
        || args.options.contains_key("local-server-lib");
    let has_v2_flag = local_server_requested
        || FUSE_V2_TRIGGER_OPTIONS
            .iter()
            .any(|opt| args.options.contains_key(*opt))
        || [
            "max-rss-bytes",
            "max-spill-bytes",
            "max-dirty-bytes",
            "max-cached-inodes",
            "max-open-files",
            "max-read-iops",
            "max-write-iops",
            "max-meta-iops",
            "max-read-bps",
            "max-write-bps",
            "quota-bytes",
            "quota-files",
        ]
        .iter()
        .any(|opt| args.options.contains_key(*opt));

    if fuse_engine == "v2" && data_plane == "legacy" {
        return Err(Error::new(
            libc::EINVAL,
            "--fuse-engine v2 conflicts with --data-plane legacy",
        ));
    }
    if fuse_engine == "v2" && direct_bos == Some(false) {
        return Err(Error::new(
            libc::EINVAL,
            "--fuse-engine v2 conflicts with --direct-bos false",
        ));
    }
    if fuse_engine == "legacy"
        && (direct_bos == Some(true)
            || matches!(data_plane, "embedded" | "clientd")
            || has_v2_flag)
    {
        return Err(Error::new(
            libc::EINVAL,
            "--fuse-engine legacy conflicts with FUSE v2 / Direct-BOS options",
        ));
    }
    if data_plane == "legacy" && (direct_bos == Some(true) || has_v2_flag) {
        return Err(Error::new(
            libc::EINVAL,
            "--data-plane legacy conflicts with FUSE v2 / Direct-BOS options",
        ));
    }
    if direct_bos == Some(false) && (matches!(data_plane, "embedded" | "clientd") || has_v2_flag) {
        return Err(Error::new(
            libc::EINVAL,
            "--direct-bos false conflicts with FUSE v2 / Direct-BOS options",
        ));
    }
    if data_plane == "embedded" && clientd_addr.is_some() {
        return Err(Error::new(
            libc::EINVAL,
            "--clientd-addr cannot be used with --data-plane embedded",
        ));
    }

    if fuse_engine == "legacy" || data_plane == "legacy" || direct_bos == Some(false) {
        return Ok(FuseEngineHint::ExplicitLegacy);
    }

    if fuse_engine == "v2"
        || direct_bos == Some(true)
        || matches!(data_plane, "embedded" | "clientd")
        || has_v2_flag
    {
        let mode = match data_plane {
            "clientd" => {
                let addr = match clientd_addr {
                    Some(addr) => addr,
                    None => dtfs_clientd::config::DEFAULT_LISTEN_DTF1
                        .parse::<std::net::SocketAddr>()
                        .map_err(|_| {
                            Error::new(libc::EINVAL, "invalid default --clientd-addr")
                        })?,
                };
                dtfs_fuse::v2::data_plane::DataPlaneMode::ExternalClientd(addr)
            }
            "embedded" => dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded,
            "auto" => match clientd_addr {
                Some(addr) => dtfs_fuse::v2::data_plane::DataPlaneMode::ExternalClientd(addr),
                None => dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded,
            },
            _ => unreachable!("validated above"),
        };
        return Ok(FuseEngineHint::ExplicitV2(mode));
    }

    Ok(FuseEngineHint::Auto)
}

#[cfg(feature = "fuse")]
fn select_auto_fuse_engine(status: Option<&Value>) -> SelectedFuseEngine {
    let direct = status
        .map(|s| {
            s.get("direct_bos").and_then(Value::as_bool) == Some(true)
                || s.get("metadata_only").and_then(Value::as_bool) == Some(true)
        })
        .unwrap_or(false);
    if direct {
        SelectedFuseEngine::V2(dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded)
    } else {
        SelectedFuseEngine::Legacy
    }
}

fn normalize_rpc_endpoint(raw: &str) -> Result<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 512
        || trimmed.chars().any(|c| c.is_whitespace() || c == '\0')
    {
        return Err(Error::new(libc::EINVAL, "invalid --rpc-endpoint"));
    }
    if let Some((scheme, rest)) = trimmed.split_once("://") {
        let rest = rest.trim_end_matches('/');
        if !matches!(scheme, "http" | "https") || rest.is_empty() {
            return Err(Error::new(libc::EINVAL, "invalid --rpc-endpoint"));
        }
        Ok(format!("{scheme}://{rest}"))
    } else {
        let rest = trimmed.trim_end_matches('/');
        if rest.is_empty() || rest.contains('/') {
            return Err(Error::new(libc::EINVAL, "invalid --rpc-endpoint"));
        }
        Ok(format!("http://{rest}"))
    }
}

fn lexical_normalize_path(path: &Path) -> std::path::PathBuf {
    use std::path::{Component, PathBuf};
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::Prefix(p) => out.push(p.as_os_str()),
            Component::RootDir => out.push("/"),
            Component::CurDir => {}
            Component::ParentDir => {
                if !out.pop() && !out.has_root() {
                    out.push("..");
                }
            }
            Component::Normal(part) => out.push(part),
        }
    }
    if out.as_os_str().is_empty() {
        PathBuf::from("/")
    } else {
        out
    }
}

/// Normalize a mountpoint path without calling `stat()` / `canonicalize()` on
/// the final mountpoint component (which would fail with `ENOTCONN` on a dead
/// FUSE mount). Relative paths are joined against `current_dir`, `.` / `..` /
/// repeated `/` and trailing `/` are collapsed, ancestor symlinks are resolved
/// via `canonicalize`, and if the final component itself is a symlink (detected
/// via `read_link`, which does not stat the target) it is resolved up to 16 hops.
fn normalize_mount_path_without_stat(raw: &Path) -> std::path::PathBuf {
    let mut current = raw.to_path_buf();
    for _ in 0..16 {
        let abs = if current.is_absolute() {
            current
        } else {
            match env::current_dir() {
                Ok(cwd) => cwd.join(current),
                Err(_) => current,
            }
        };
        let lexical = lexical_normalize_path(&abs);
        let resolved = match lexical.file_name().map(std::ffi::OsStr::to_os_string) {
            None => lexical,
            Some(leaf) => {
                let mut suffix = vec![leaf];
                let mut parent = lexical.parent();
                let mut found = None;
                while let Some(dir) = parent {
                    if let Ok(canon) = std::fs::canonicalize(dir) {
                        let mut path = canon;
                        for part in suffix.into_iter().rev() {
                            path.push(part);
                        }
                        found = Some(path);
                        break;
                    }
                    let Some(name) = dir.file_name().map(std::ffi::OsStr::to_os_string) else {
                        break;
                    };
                    suffix.push(name);
                    parent = dir.parent();
                }
                found.unwrap_or(lexical)
            }
        };
        // `read_link` inspects only the symlink inode on the parent filesystem
        // and never stats a mounted target (on a mountpoint it fails EINVAL or
        // ENOTCONN, ending the loop cleanly).
        match std::fs::read_link(&resolved) {
            Ok(target) => {
                current = if target.is_absolute() {
                    target
                } else {
                    resolved
                        .parent()
                        .map(|p| p.join(&target))
                        .unwrap_or(target)
                };
            }
            Err(_) => return resolved,
        }
    }
    lexical_normalize_path(&current)
}

fn default_v2_cache_base() -> String {
    // SAFETY: geteuid has no preconditions or side effects.
    let uid = unsafe { libc::geteuid() };
    if uid == 0 {
        "/var/lib/dtfs/fuse-cache".to_owned()
    } else {
        format!("/tmp/dtfs-fuse-cache-{uid}")
    }
}

/// Derive a per-mountpoint deterministic cache directory so two concurrent
/// FUSE v2 mounts omitting `--cache-dir` never share `stage/` spill files or
/// collide on `cas/`.
fn default_v2_cache_dir(mountpoint: &Path) -> String {
    let base = default_v2_cache_base();
    let normalized = normalize_mount_path_without_stat(mountpoint);
    let digest = hex::encode(Sha256::digest(normalized.as_os_str().as_encoded_bytes()));
    format!("{base}/{}", &digest[..16])
}

/// Acquire a non-blocking exclusive advisory flock on `<cache_dir>/.dtfs-fuse-v2.lock`
/// so two live embedded FUSE v2 mounts explicitly passed the same `--cache-dir`
/// cannot wipe each other's NVMe `stage/` spill files.
fn acquire_v2_cache_dir_lock(cache_dir: &Path) -> Result<File> {
    use std::os::fd::AsRawFd;
    std::fs::create_dir_all(cache_dir).map_err(ioerror)?;
    let lock_path = cache_dir.join(".dtfs-fuse-v2.lock");
    let file = std::fs::OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .open(&lock_path)
        .map_err(ioerror)?;
    // SAFETY: `file` is a valid live descriptor and flags are LOCK_EX | LOCK_NB.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        let err = std::io::Error::last_os_error();
        let raw = err.raw_os_error();
        if raw == Some(libc::EWOULDBLOCK) || raw == Some(libc::EAGAIN) {
            return Err(Error::new(
                libc::EBUSY,
                format!(
                    "FUSE v2 cache directory {} is already locked by another live mount ({}); \
                     pass a distinct --cache-dir or omit --cache-dir for automatic per-mountpoint isolation",
                    cache_dir.display(),
                    lock_path.display()
                ),
            ));
        }
        return Err(ioerror(err));
    }
    Ok(file)
}

fn validate_mount_root(raw: &str) -> Result<String> {
    if !raw.starts_with('/') || raw.contains('\0') {
        return Err(Error::new(
            libc::EINVAL,
            "--root must be an absolute path starting with '/'",
        ));
    }
    if raw == "/" {
        return Ok("/".to_owned());
    }
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return Err(Error::new(
            libc::EINVAL,
            "--root must not contain empty path components",
        ));
    }
    for part in trimmed[1..].split('/') {
        if part.is_empty() || part == "." || part == ".." {
            return Err(Error::new(
                libc::EINVAL,
                "--root must not contain '.', '..', or empty path components",
            ));
        }
    }
    Ok(trimmed.to_owned())
}

const FUSE_V2_IGNORED_LEGACY_OPTIONS: &[&str] = &[
    "cache-profile",
    "cache-bytes",
    "cache-disk",
    "cache-disk-bytes",
    "cache-disk-percent",
    "cache-disk-block-bytes",
    "cache-disk-min-free-bytes",
    "cache-disk-verify",
    "cache-disk-dirty-bytes",
    "cache-disk-meta-bytes",
    "data-transport",
    "peer-page-reads",
    "peer-page-pack-coalescing",
    "snap-admin",
    "prefetch",
    "prefetch-meta-ttl-ms",
    "prefetch-wait-ms",
    "prefetch-timeout-ms",
    "prefetch-max-blob-bytes",
    "prefetch-max-file-bytes",
    "prefetch-cache-bytes",
];

fn ignored_legacy_flags_for_v2(args: &Args) -> Vec<&'static str> {
    FUSE_V2_IGNORED_LEGACY_OPTIONS
        .iter()
        .copied()
        .filter(|opt| args.options.contains_key(*opt))
        .collect()
}

fn extract_endpoint_host(endpoint: &str) -> Option<String> {
    let primary = endpoint.split(',').next()?.trim();
    let without_scheme = primary
        .split_once("://")
        .map(|(_, rest)| rest)
        .unwrap_or(primary);
    let authority = without_scheme.split('/').next()?.trim();
    if authority.is_empty() {
        return None;
    }
    let host_port = authority
        .rsplit_once('@')
        .map(|(_, hp)| hp)
        .unwrap_or(authority);
    if let Some(rest) = host_port.strip_prefix('[') {
        let end = rest.find(']')?;
        let inner = &rest[..end];
        if inner.is_empty() {
            return None;
        }
        return Some(format!("[{inner}]"));
    }
    let host = match host_port.rsplit_once(':') {
        Some((h, port)) if !h.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => h,
        _ => host_port,
    };
    (!host.is_empty()).then(|| host.to_owned())
}

fn is_loopback_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare.eq_ignore_ascii_case("localhost") || bare == "127.0.0.1" || bare == "::1"
}

fn is_unspecified_host(host: &str) -> bool {
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    bare == "0.0.0.0" || bare == "::" || bare == "*"
}

fn extract_addr_port(addr: &str) -> Option<&str> {
    let without_scheme = addr.split_once("://").map(|(_, r)| r).unwrap_or(addr);
    let authority = without_scheme.split('/').next()?.trim();
    if let Some(rest) = authority.strip_prefix('[') {
        let (_, after) = rest.split_once(']')?;
        let port = after.strip_prefix(':')?;
        return (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some(port);
    }
    let (_, port) = authority.rsplit_once(':')?;
    (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some(port)
}

/// Resolve the metadata gRPC endpoint when `--rpc-endpoint` is omitted.
/// Checks server `status` (`rpc_endpoint` / `fuse_listen`) first; if absent and
/// `--endpoint` points to a non-loopback host, derives `<host>:<default_port>`
/// and returns a warning instead of silently dialing `127.0.0.1:7921`.
fn resolve_default_rpc_endpoint(
    explicit_rpc: Option<&str>,
    http_endpoint: &str,
    status: Option<&Value>,
) -> (String, Option<String>) {
    if let Some(explicit) = explicit_rpc {
        return (explicit.to_owned(), None);
    }
    let http_host = extract_endpoint_host(http_endpoint);
    if let Some(reported) = status.and_then(|s| {
        s.get("rpc_endpoint")
            .or_else(|| s.get("fuse_listen"))
            .and_then(Value::as_str)
            .map(str::trim)
            .filter(|v| !v.is_empty())
    }) {
        if let Some(rep_host) = extract_endpoint_host(reported) {
            if is_unspecified_host(&rep_host) {
                if let (Some(host), Some(port)) = (&http_host, extract_addr_port(reported)) {
                    return (format!("{host}:{port}"), None);
                }
            } else {
                return (reported.to_owned(), None);
            }
        }
    }
    if let Some(host) = http_host {
        if !is_loopback_host(&host) && !is_unspecified_host(&host) {
            let default_port = extract_addr_port(dtfs_client::DEFAULT_RPC_ENDPOINT).unwrap_or("7921");
            let derived = format!("{host}:{default_port}");
            let warning = format!(
                "dtfs: warning: --rpc-endpoint was omitted with non-loopback --endpoint {http_endpoint}; \
                 deriving {derived} instead of {} (pass --rpc-endpoint HOST:PORT explicitly if the gRPC port differs)",
                dtfs_client::DEFAULT_RPC_ENDPOINT
            );
            return (derived, Some(warning));
        }
    }
    (dtfs_client::DEFAULT_RPC_ENDPOINT.to_owned(), None)
}

fn fallback_contract_path(mountpoint: &Path) -> std::path::PathBuf {
    // SAFETY: geteuid has no preconditions or side effects.
    let uid = unsafe { libc::geteuid() };
    let canonical = std::fs::canonicalize(mountpoint)
        .unwrap_or_else(|_| normalize_mount_path_without_stat(mountpoint));
    let digest = hex::encode(Sha256::digest(canonical.as_os_str().as_encoded_bytes()));
    std::path::PathBuf::from(format!("/tmp/dtfs-run-{uid}/contract-{}.json", &digest[..16]))
}

struct ContractFileGuard(Option<std::path::PathBuf>);

impl Drop for ContractFileGuard {
    fn drop(&mut self) {
        if let Some(path) = self.0.take() {
            let _ = std::fs::remove_file(path);
        }
    }
}

fn write_contract_file_atomic(path: &Path, doc: &Value) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    let tmp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    let body = serde_json::to_vec_pretty(doc).map_err(std::io::Error::other)?;
    std::fs::write(&tmp, body)?;
    if let Err(err) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(err);
    }
    Ok(())
}

#[cfg(feature = "fuse")]
fn build_v2_mount_contract(
    cfg: &dtfs_fuse::v2::fs::FuseV2Config,
    server_fsync: Option<String>,
    mut interfaces: Vec<String>,
) -> (String, Value) {
    interfaces.sort();
    interfaces.dedup();
    let data_plane = match cfg.data_plane_mode {
        dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded => "embedded",
        dtfs_fuse::v2::data_plane::DataPlaneMode::ExternalClientd(_) => "clientd",
    };
    let cache_profile = match cfg.data_plane_mode {
        dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded => "direct-bos-embedded",
        dtfs_fuse::v2::data_plane::DataPlaneMode::ExternalClientd(_) => "direct-bos-clientd",
    };
    let fsync = if cfg.fsync_memory { "memory" } else { "durable" };
    let write_ack = if cfg.writeback_cache {
        "client-page-cache"
    } else {
        "client-write-buffer"
    };
    let contract = dtfs_fuse::MountContract {
        driver: "fuse",
        fsync,
        cache_profile,
        write_ack,
        exclusive: cfg.exclusive,
        server_fsync: server_fsync.clone(),
        interfaces: interfaces.clone(),
    };
    let line = contract.line(&cfg.mountpoint, &cfg.root_path);
    let doc = json!({
        "driver": "fuse",
        "engine": "v2",
        "data_plane": data_plane,
        "mountpoint": cfg.mountpoint.display().to_string(),
        "root": cfg.root_path,
        "fsync": fsync,
        "cache_profile": cache_profile,
        "claim": if cfg.exclusive { "exclusive" } else { "shared" },
        "exclusive": cfg.exclusive,
        "write_ack": write_ack,
        "server_fsync": server_fsync,
        "interfaces": interfaces,
    });
    (line, doc)
}

#[cfg(feature = "fuse")]
fn publish_v2_mount_contract(mountpoint: &Path, line: &str, doc: &Value) -> ContractFileGuard {
    eprintln!("{line}");
    let primary = default_contract_path(mountpoint);
    match write_contract_file_atomic(&primary, doc) {
        Ok(()) => ContractFileGuard(Some(primary)),
        Err(primary_err) => {
            let fallback = fallback_contract_path(mountpoint);
            match write_contract_file_atomic(&fallback, doc) {
                Ok(()) => {
                    eprintln!(
                        "dtfs: published FUSE v2 mount contract at fallback {} ({} unavailable: {primary_err})",
                        fallback.display(),
                        primary.display()
                    );
                    ContractFileGuard(Some(fallback))
                }
                Err(fallback_err) => {
                    eprintln!(
                        "dtfs: cannot publish FUSE v2 mount contract at {} ({primary_err}) or {} ({fallback_err})",
                        primary.display(),
                        fallback.display()
                    );
                    ContractFileGuard(None)
                }
            }
        }
    }
}

fn is_mountpoint_enotconn(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;
    let Ok(cpath) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let mut st = std::mem::MaybeUninit::<libc::stat>::uninit();
    // SAFETY: `cpath` is NUL-terminated and `st` points to writable `libc::stat` storage.
    if unsafe { libc::lstat(cpath.as_ptr(), st.as_mut_ptr()) } != 0 {
        return matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOTCONN | libc::EIO | libc::ESTALE)
        );
    }
    // `lstat` can succeed from VFS root `attr_timeout` right after a FUSE crash;
    // `statfs(2)` bypasses attr caching and immediately reports `ENOTCONN`.
    let mut sfs = std::mem::MaybeUninit::<libc::statfs>::uninit();
    // SAFETY: `cpath` is NUL-terminated and `sfs` points to writable `libc::statfs` storage.
    if unsafe { libc::statfs(cpath.as_ptr(), sfs.as_mut_ptr()) } != 0 {
        return matches!(
            std::io::Error::last_os_error().raw_os_error(),
            Some(libc::ENOTCONN | libc::EIO | libc::ESTALE)
        );
    }
    false
}

fn run_fusermount_bin(bin: &str, path: &Path, lazy: bool, enotconn: bool) -> std::result::Result<bool, std::io::Error> {
    let flag = if lazy { "-uz" } else { "-u" };
    let status = std::process::Command::new(bin)
        .arg(flag)
        .arg("--")
        .arg(path)
        .status()?;
    if status.success() {
        return Ok(true);
    }
    if !lazy && enotconn {
        let retry = std::process::Command::new(bin)
            .arg("-uz")
            .arg("--")
            .arg(path)
            .status()?;
        if retry.success() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn unmount_fuse(path: &Path, lazy: bool) -> Result<()> {
    let enotconn = is_mountpoint_enotconn(path);
    let mut helper_ran = false;
    for bin in ["fusermount3", "fusermount"] {
        match run_fusermount_bin(bin, path, lazy, enotconn) {
            Ok(true) => return Ok(()),
            Ok(false) => {
                helper_ran = true;
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => {
                helper_ran = true;
            }
        }
    }
    // Fallback to direct umount2(2) when fusermount3/fusermount is absent or
    // running as root (e.g. minimal CSI / container environments).
    match kernel::unmount_with_flags(path, lazy) {
        Ok(()) => Ok(()),
        Err(_) if !lazy && enotconn => kernel::unmount_with_flags(path, true),
        Err(err) if err.code == libc::EPERM && helper_ran => Err(Error::new(
            libc::EBUSY,
            "fusermount3/fusermount unmount failed (target may be busy; retry with --lazy)",
        )),
        Err(err) => Err(err),
    }
}

fn check_server_fsync(server_fsync: Option<&str>, allow_weakened_fsync: bool) -> Result<bool> {
    if server_fsync == Some("memory") && !allow_weakened_fsync {
        return Err(Error::new(
            libc::EINVAL,
            "server fsync=memory weakens the requested durable fsync barrier \
             (every FUSE cache profile keeps a durable barrier); pass \
             --allow-weakened-fsync true only for tmp-fs data whose loss is acceptable",
        ));
    }
    if server_fsync.is_none() {
        eprintln!(
            "dtfs: server did not report its fsync policy; the mount proceeds \
             assuming the durable barrier is honoured"
        );
    }
    Ok(server_fsync == Some("memory"))
}

#[cfg(feature = "fuse")]
#[allow(clippy::too_many_arguments)]
fn build_fuse_v2_config(
    args: &Args,
    endpoint: &str,
    rpc_endpoint: &str,
    token: String,
    mountpoint: &Path,
    data_plane_mode: dtfs_fuse::v2::data_plane::DataPlaneMode,
    exclusive: bool,
    allow_other: bool,
    timeout_seconds: u64,
) -> Result<dtfs_fuse::v2::fs::FuseV2Config> {
    let read_only = bool_option(args, "read-only")?;
    let meta_http_endpoint = endpoint
        .split(',')
        .next()
        .unwrap_or(endpoint)
        .trim()
        .trim_end_matches('/')
        .to_owned();
    if meta_http_endpoint.is_empty() {
        return Err(Error::new(libc::EINVAL, "invalid --endpoint"));
    }
    let meta_grpc_endpoint = normalize_rpc_endpoint(rpc_endpoint)?;
    if !(1..=3600).contains(&timeout_seconds) {
        return Err(Error::new(
            libc::EINVAL,
            "--timeout-seconds must be 1..=3600",
        ));
    }

    let cache_dir = match args.options.get("cache-dir") {
        Some(raw) => {
            if raw.trim().is_empty() || raw.contains('\0') {
                return Err(Error::new(libc::EINVAL, "invalid --cache-dir"));
            }
            raw.clone()
        }
        None => default_v2_cache_dir(mountpoint),
    };

    let mut clientd_config = dtfs_clientd::config::Config::for_embedded_compact(
        meta_http_endpoint.clone(),
        token.clone(),
        cache_dir,
    );
    if args.options.contains_key("ram-write-bytes") {
        let v = args.number("ram-write-bytes", 0)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--ram-write-bytes must be >= 1"));
        }
        clientd_config.ram_write_bytes = v;
    }
    if args.options.contains_key("ram-read-bytes") {
        clientd_config.ram_read_bytes = args.number("ram-read-bytes", 0)?;
    }
    if args.options.contains_key("disk-cache-bytes") {
        clientd_config.disk_cache_bytes = args.number("disk-cache-bytes", 0)?;
    }
    if args.options.contains_key("pack-target-bytes") {
        let v = checked_usize(args.number("pack-target-bytes", 0)?)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--pack-target-bytes must be >= 1"));
        }
        clientd_config.pack_target_bytes = v;
    }
    if args.options.contains_key("flush-interval-ms") {
        let v = args.number("flush-interval-ms", 0)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--flush-interval-ms must be >= 1"));
        }
        clientd_config.flush_interval_ms = v;
    }
    if args.options.contains_key("flush-dirty-bytes") {
        let v = args.number("flush-dirty-bytes", 0)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--flush-dirty-bytes must be >= 1"));
        }
        clientd_config.flush_dirty_bytes = v;
    }
    if args.options.contains_key("bos-max-concurrency") {
        let v = checked_usize(args.number("bos-max-concurrency", 0)?)?;
        if !(1..=1024).contains(&v) {
            return Err(Error::new(
                libc::EINVAL,
                "--bos-max-concurrency must be 1..=1024",
            ));
        }
        clientd_config.bos_max_concurrency = v;
    }
    if args.options.contains_key("bos-pool-idle-per-host") {
        let v = checked_usize(args.number("bos-pool-idle-per-host", 0)?)?;
        if !(1..=1024).contains(&v) {
            return Err(Error::new(
                libc::EINVAL,
                "--bos-pool-idle-per-host must be 1..=1024",
            ));
        }
        clientd_config.bos_pool_idle_per_host = v;
    }
    if args.options.contains_key("read-bps") {
        clientd_config.read_bps = Some(args.number("read-bps", 0)?);
    }
    if args.options.contains_key("write-bps") {
        clientd_config.write_bps = Some(args.number("write-bps", 0)?);
    }
    if let Some(raw) = args.options.get("bos-access-key-env") {
        if raw.trim().is_empty()
            || raw
                .chars()
                .any(|c| c.is_whitespace() || c == '=' || c == '\0')
        {
            return Err(Error::new(libc::EINVAL, "invalid --bos-access-key-env"));
        }
        clientd_config.bos_access_key_env = raw.clone();
    }
    if let Some(raw) = args.options.get("bos-secret-key-env") {
        if raw.trim().is_empty()
            || raw
                .chars()
                .any(|c| c.is_whitespace() || c == '=' || c == '\0')
        {
            return Err(Error::new(libc::EINVAL, "invalid --bos-secret-key-env"));
        }
        clientd_config.bos_secret_key_env = raw.clone();
    }

    let mut cfg = dtfs_fuse::v2::fs::FuseV2Config::default();
    cfg.meta_http_endpoint = meta_http_endpoint;
    cfg.meta_grpc_endpoint = meta_grpc_endpoint;
    cfg.token = token;
    cfg.root_path = validate_mount_root(&args.opt("root", "/"))?;
    cfg.mountpoint = mountpoint.to_path_buf();
    cfg.allow_other = allow_other;
    cfg.read_only = read_only;
    cfg.exclusive = exclusive;
    cfg.initial_coherence_mode = if exclusive {
        dtfs_fuse::v2::fs::CoherenceMode::SingleWriter
    } else {
        dtfs_fuse::v2::fs::CoherenceMode::SharedCoherent
    };
    cfg.data_plane_mode = data_plane_mode;
    cfg.clientd_config = clientd_config;

    let default_ttl_ms = if exclusive { 15_000 } else { 1000 };
    let ttl_ms = args.number("metadata-ttl-ms", default_ttl_ms)?;
    if ttl_ms > 30_000 {
        return Err(Error::new(
            libc::EINVAL,
            "--metadata-ttl-ms must be 0..=30000",
        ));
    }
    cfg.metadata_ttl = Duration::from_millis(ttl_ms);

    let max_inodes = checked_usize(args.number("max-entries", 262_144)?)?;
    if max_inodes == 0 {
        return Err(Error::new(libc::EINVAL, "--max-entries must be >= 1"));
    }
    cfg.max_inodes = max_inodes;
    cfg.max_dir_entries = max_inodes.saturating_mul(2).max(max_inodes);

    if args.options.contains_key("fuse-workers") {
        let workers = checked_usize(args.number("fuse-workers", 0)?)?;
        if !(1..=32).contains(&workers) {
            return Err(Error::new(libc::EINVAL, "--fuse-workers must be 1..=32"));
        }
        cfg.fuse_workers = workers;
    }
    if args.options.contains_key("fuse-max-background") {
        let raw = args.number("fuse-max-background", 0)?;
        let max_bg = u16::try_from(raw)
            .ok()
            .filter(|n| *n >= 1)
            .ok_or_else(|| {
                Error::new(libc::EINVAL, "--fuse-max-background must be 1..=65535")
            })?;
        cfg.max_background = max_bg;
        cfg.congestion_threshold = ((u32::from(max_bg) * 3) / 4).max(1) as u16;
    }
    // Linux FUSE writeback cache assumes single-mount ownership of i_size/mtime;
    // enable by default for exclusive single-writer mounts, disable by default for
    // multi-client SharedCoherent mounts unless explicitly overridden.
    cfg.writeback_cache = bool_option_default(args, "fuse-writeback", cfg.exclusive)?;
    cfg.splice = tri_state_bool_option(args, "fuse-splice", true)?;
    cfg.passthrough = tri_state_bool_option(args, "fuse-passthrough", true)?;
    cfg.io_uring = tri_state_bool_option(args, "fuse-io-uring", true)?;
    cfg.exclusive_positive_cache = bool_option_default(args, "fuse-exclusive-positive-cache", false)?;
    if args.options.contains_key("fuse-request-timeout") {
        let raw = args.number("fuse-request-timeout", 0)?;
        cfg.request_timeout_secs = u16::try_from(raw).map_err(|_| {
            Error::new(libc::EINVAL, "--fuse-request-timeout must be 0..=65535")
        })?;
    }

    cfg.rpc_max_connections = if args.options.contains_key("rpc-connections") {
        let conns = args.number("rpc-connections", 4)?;
        if !(1..=64).contains(&conns) {
            return Err(Error::new(libc::EINVAL, "--rpc-connections must be 1..=64"));
        }
        checked_usize(conns)?
    } else {
        4
    };
    cfg.rpc_concurrency = if args.options.contains_key("rpc-concurrency") {
        let conc = args.number("rpc-concurrency", 64)?;
        if !(1..=1024).contains(&conc) {
            return Err(Error::new(
                libc::EINVAL,
                "--rpc-concurrency must be 1..=1024",
            ));
        }
        checked_usize(conc)?
    } else {
        64
    };
    cfg.rpc_timeout = Duration::from_secs(timeout_seconds);

    if let Some(raw) = args.options.get("metrics-listen") {
        let addr = raw.parse::<std::net::SocketAddr>().map_err(|_| {
            Error::new(libc::EINVAL, "--metrics-listen must be a valid IP:port")
        })?;
        cfg.metrics_listen = Some(addr);
    }

    if let Some(raw) = args.options.get("coherence-endpoint") {
        let trimmed = raw.trim();
        if trimmed.eq_ignore_ascii_case("off")
            || trimmed.eq_ignore_ascii_case("none")
            || trimmed.eq_ignore_ascii_case("false")
        {
            cfg.coherence_endpoint = Some("off".to_owned());
        } else {
            let normalized = normalize_rpc_endpoint(trimmed).map_err(|_| {
                Error::new(
                    libc::EINVAL,
                    "--coherence-endpoint must be off or a valid http(s)://host:port URL",
                )
            })?;
            cfg.coherence_endpoint = Some(normalized);
        }
    }

    if args.options.contains_key("coherence-lease-ttl-secs") {
        let ttl = args.number("coherence-lease-ttl-secs", 60)?;
        if !(15..=300).contains(&ttl) {
            return Err(Error::new(
                libc::EINVAL,
                "--coherence-lease-ttl-secs must be 15..=300",
            ));
        }
        cfg.coherence_lease_ttl_secs = ttl;
    }

    // v0.3.0 statfs usage scope (`global` | `mount_root` | `path`).
    if let Some(raw_usage) = args.options.get("statfs-usage") {
        cfg.statfs_usage = match raw_usage.as_str() {
            "global" => dtfs_fuse::v2::fs::StatfsUsageMode::Global,
            "mount_root" | "path" => dtfs_fuse::v2::fs::StatfsUsageMode::MountRoot,
            other => {
                return Err(Error::new(
                    libc::EINVAL,
                    format!("--statfs-usage must be global or mount_root, not {other}"),
                ));
            }
        };
    }

    // v0.3.0 hard limits, QoS & quota parity options.
    if args.options.contains_key("max-rss-bytes") {
        let v = args.number("max-rss-bytes", 0)?;
        cfg.max_rss_bytes = v;
        cfg.clientd_config.max_rss_bytes = v;
    }
    if args.options.contains_key("max-dirty-bytes") {
        let v = args.number("max-dirty-bytes", 0)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--max-dirty-bytes must be >= 1"));
        }
        cfg.clientd_config.max_dirty_bytes_total = v;
    }
    if args.options.contains_key("max-spill-bytes") {
        let v = args.number("max-spill-bytes", 0)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--max-spill-bytes must be >= 1"));
        }
        cfg.clientd_config.max_spill_bytes = v;
    }
    if args.options.contains_key("max-cached-inodes") {
        let v = checked_usize(args.number("max-cached-inodes", 0)?)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--max-cached-inodes must be >= 1"));
        }
        cfg.max_inodes = v;
        cfg.max_dir_entries = v.saturating_mul(2).max(v);
        cfg.max_pinned_inodes = v;
        cfg.hard_max_pinned_inodes = v.saturating_mul(2).max(v);
    }
    if args.options.contains_key("max-open-files") {
        let v = checked_usize(args.number("max-open-files", 0)?)?;
        if v == 0 {
            return Err(Error::new(libc::EINVAL, "--max-open-files must be >= 1"));
        }
        cfg.max_open_handles = v;
    }
    if args.options.contains_key("max-read-iops") {
        let v = args.number("max-read-iops", 0)?;
        cfg.max_read_iops = v;
        cfg.clientd_config.max_read_iops = v;
    }
    if args.options.contains_key("max-write-iops") {
        let v = args.number("max-write-iops", 0)?;
        cfg.max_write_iops = v;
        cfg.clientd_config.max_write_iops = v;
    }
    if args.options.contains_key("max-meta-iops") {
        let v = args.number("max-meta-iops", 0)?;
        cfg.max_meta_iops = v;
        cfg.clientd_config.max_meta_iops = v;
    }
    if args.options.contains_key("max-read-bps") {
        let v = args.number("max-read-bps", 0)?;
        cfg.max_read_bps = v;
        cfg.clientd_config.max_read_bytes_per_sec = v;
    }
    if args.options.contains_key("max-write-bps") {
        let v = args.number("max-write-bps", 0)?;
        cfg.max_write_bps = v;
        cfg.clientd_config.max_write_bytes_per_sec = v;
    }
    if args.options.contains_key("quota-bytes") {
        cfg.quota_bytes = args.number("quota-bytes", 0)?;
    }
    if args.options.contains_key("quota-files") {
        cfg.quota_files = args.number("quota-files", 0)?;
    }

    // v0.3.0 zero-copy in-process standalone local server (`--local-server` / `dtfs local-mount`).
    if let Some(local_backend) = args.options.get("local-backend") {
        cfg.clientd_config.local_backend = Some(local_backend.clone());
    }
    let local_server_enabled =
        bool_option(args, "local-server")? || args.options.contains_key("local-server-lib");
    if local_server_enabled {
        let lib_path = args
            .options
            .get("local-server-lib")
            .cloned()
            .or_else(|| env::var("DTFS_LOCAL_SERVER_LIB").ok())
            .unwrap_or_else(|| "/usr/lib/dtfs/libdtfs_local_server.so".to_owned());
        cfg.local_server_lib = Some(std::path::PathBuf::from(lib_path));
        cfg.local_server_sha256 = args
            .options
            .get("local-server-sha256")
            .cloned()
            .or_else(|| env::var("DTFS_LOCAL_SERVER_SHA256").ok());
        cfg.allow_unverified_local_lib = bool_option(args, "allow-unverified-local-lib")?;
        let mut local_cfg = json!({
            "cache_dir": cfg.clientd_config.cache_dir,
        });
        if let Some(p) = args.options.get("bos-config") {
            local_cfg["bos_config"] = json!(p);
        }
        if let Some(p) = args.options.get("local-backend") {
            local_cfg["local_backend"] = json!(p);
        }
        if let Some(p) = args.options.get("local-admin-socket") {
            local_cfg["admin_socket"] = json!(p);
        }
        if cfg.quota_bytes > 0 {
            local_cfg["quota_bytes"] = json!(cfg.quota_bytes);
        }
        if cfg.quota_files > 0 {
            local_cfg["quota_files"] = json!(cfg.quota_files);
        }
        if cfg.max_read_iops > 0 {
            local_cfg["max_read_iops"] = json!(cfg.max_read_iops);
        }
        if cfg.max_write_iops > 0 {
            local_cfg["max_write_iops"] = json!(cfg.max_write_iops);
        }
        if cfg.max_meta_iops > 0 {
            local_cfg["max_meta_iops"] = json!(cfg.max_meta_iops);
        }
        if cfg.max_read_bps > 0 {
            local_cfg["max_read_bytes_per_sec"] = json!(cfg.max_read_bps);
        }
        if cfg.max_write_bps > 0 {
            local_cfg["max_write_bytes_per_sec"] = json!(cfg.max_write_bps);
        }
        cfg.local_server_config_json = Some(local_cfg.to_string());
    }

    cfg.validate_exclusive_positive_cache()
        .map_err(|reason| Error::new(libc::EINVAL, reason))?;
    Ok(cfg)
}
/// `snapshot upload --action` (A3-9): the daemon implements
/// start/pause/resume/retry and the documented action-less form means
/// `start` (PRD snapshot-local-clone.md §4.1). Parsing the value here fails a
/// typo on the CLI with EINVAL plus the usage line instead of deferring it to
/// the admin socket.
fn snap_upload_action(args: &Args) -> Result<&'static str> {
    let value = args.opt("action", "start");
    match value.as_str() {
        "start" => Ok("start"),
        "pause" => Ok("pause"),
        "resume" => Ok("resume"),
        "retry" => Ok("retry"),
        other => Err(Error::new(
            libc::EINVAL,
            format!(
                "--action must be start, pause, resume or retry, not {other:?} \
                 (usage: dtfs snapshot upload NAME [--action start|pause|resume|retry])"
            ),
        )),
    }
}
/// `--meta-batch` (kernel mount only), default on.  `false` translates to
/// the module's `meta_batch=off` regression switch; see WIRE.md op35.
fn meta_batch_option(args: &Args) -> Result<bool> {
    match args.opt("meta-batch", "true").as_str() {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Error::new(libc::EINVAL, "--meta-batch must be true or false")),
    }
}
fn local_meta_option(args: &Args) -> Result<Option<bool>> {
    match args.options.get("local-meta").map(String::as_str) {
        None => Ok(None),
        Some("true" | "on" | "1") => Ok(Some(true)),
        Some("false" | "off" | "0") => Ok(Some(false)),
        Some(_) => Err(Error::new(
            libc::EINVAL,
            "--local-meta must be true, false, on or off",
        )),
    }
}
fn checked_usize(n: u64) -> Result<usize> {
    usize::try_from(n).map_err(|_| Error::new(libc::EOVERFLOW, "value exceeds platform size"))
}
/// Phase 4 local-disk cache overrides for a kernel mount: `--cache-disk`
/// maps to `cache_disk_path=`, plus `--cache-disk-bytes`,
/// `--cache-disk-percent`, `--cache-disk-verify` and `--cache-disk-dirty-bytes`. The node-level
/// `--cache-disk-min-free-bytes`/`--cache-disk-block-bytes` and the FUSE
/// metadata tier were already refused by the caller's FUSE-only list.
fn kernel_cache_disk_options(args: &Args) -> Result<kernel::CacheDiskOptions> {
    let path = args.options.get("cache-disk").cloned();
    let bytes = args
        .options
        .get("cache-disk-bytes")
        .map(|_| args.number("cache-disk-bytes", 0))
        .transpose()?;
    let percent = args
        .options
        .get("cache-disk-percent")
        .map(|_| args.number("cache-disk-percent", u64::from(kernel::DEFAULT_CACHE_DISK_PERCENT)))
        .transpose()?
        .map(|value| {
            u32::try_from(value)
                .map_err(|_| Error::new(libc::EINVAL, "--cache-disk-percent must be 1..=90"))
        })
        .transpose()?;
    let verify = match args.options.get("cache-disk-verify").map(String::as_str) {
        None => None,
        Some("true") => Some(true),
        Some("false") => Some(false),
        Some(other) => {
            return Err(Error::new(
                libc::EINVAL,
                format!("--cache-disk-verify must be true or false, not {other}"),
            ))
        }
    };
    let dirty_bytes = args
        .options
        .get("cache-disk-dirty-bytes")
        .map(|value| {
            // Match dtfs_cdisk_parse_u64: at most 20 unsigned decimal digits.
            if value.len() > 20 || !value.bytes().all(|b| b.is_ascii_digit()) {
                return Err(Error::new(libc::EINVAL, "invalid --cache-disk-dirty-bytes"));
            }
            args.number("cache-disk-dirty-bytes", 0)
        })
        .transpose()?;
    let options = kernel::CacheDiskOptions {
        path,
        bytes,
        percent,
        verify,
        dirty_bytes,
    };
    options.validate()?;
    options.validate_staging(
        bool_option(args, "exclusive")?,
        bool_option_default(args, "read-only", args.options.contains_key("gds-ext4-dir"))?,
    )?;
    Ok(options)
}
/// Deterministic aggregate over sorted per-entry lines (path/kind/mode/size/
/// content-digest). Sorting makes the digest independent of walk order.
fn tree_hash_aggregate(lines: &mut Vec<String>) -> String {
    lines.sort();
    let mut aggregate = Sha256::new();
    for line in lines.iter() {
        aggregate.update(line.as_bytes());
        aggregate.update(b"\n");
    }
    hex::encode(aggregate.finalize())
}

fn output(value: Value) -> Result<()> {
    let mut out = std::io::stdout().lock();
    serde_json::to_writer_pretty(&mut out, &value)
        .map_err(|e| Error::new(libc::EIO, e.to_string()))?;
    writeln!(out).map_err(ioerror)
}
/// Normalize top-level command aliases (`dtfs local-mount <MOUNTPOINT>` -> `dtfs mount <MOUNTPOINT> --local-server=true`).
fn normalize_cli_command(mut args: Args) -> Result<Args> {
    if args.words.first().map(String::as_str) == Some("local-mount") {
        if args.options.get("local-server").map(String::as_str) == Some("false") {
            return Err(Error::new(
                libc::EINVAL,
                "`dtfs local-mount` conflicts with --local-server=false",
            ));
        }
        args.words[0] = "mount".to_owned();
        args.options
            .entry("local-server".to_owned())
            .or_insert_with(|| "true".to_owned());
    }
    Ok(args)
}

/// RAII temporary `0600` token file for passing a Device-Flow PAT to `dtfs.ko` via `token_fd`.
struct EphemeralTokenFile {
    path: std::path::PathBuf,
    file: File,
}

impl EphemeralTokenFile {
    fn create(token: &str) -> Result<Self> {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = env::temp_dir().join(format!(
            ".dtfs-device-token-{}-{}.tok",
            std::process::id(),
            nanos
        ));
        let mut bytes = token.as_bytes().to_vec();
        bytes.push(b'\n');
        dtfs_client::auth::write_secret_file_atomic(&path, &bytes)?;
        let file = File::open(&path).map_err(ioerror)?;
        Ok(Self { path, file })
    }
}

impl Drop for EphemeralTokenFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.path);
    }
}

fn print_device_auth_prompt(start: &dtfs_client::auth::DeviceAuthResponse) {
    let url = start
        .verification_uri_complete
        .as_deref()
        .unwrap_or(&start.verification_uri);
    eprintln!("Open this URL in your browser to authenticate DTFS:");
    eprintln!("  {url}");
    eprintln!("User code: {}", start.user_code);
}

fn resolve_bearer_token_with_store(
    explicit_token: &str,
    endpoint: &str,
) -> Result<String> {
    if !explicit_token.is_empty() {
        return Ok(explicit_token.to_owned());
    }
    let creds_path = dtfs_client::auth::default_credentials_path()?;
    if let Some(cred) = dtfs_client::auth::load_valid_credential(&creds_path, endpoint)? {
        return Ok(cred.token);
    }
    Ok(String::new())
}

fn kernel_gds_ext4_dir(args: &Args) -> Result<Option<&Path>> {
    let Some(raw) = args.options.get("gds-ext4-dir") else {
        return Ok(None);
    };
    if args.words.first().map(String::as_str) != Some("mount")
        || args.opt("driver", "fuse") != "kernel"
    {
        return Err(Error::new(
            libc::EINVAL,
            "--gds-ext4-dir requires mount --driver kernel",
        ));
    }
    if !bool_option_default(args, "read-only", true)? || args.opt("report-fstype", "ext4") != "ext4"
    {
        return Err(Error::new(
            libc::EINVAL,
            "--gds-ext4-dir requires read-only ext4 snapshots",
        ));
    }
    // A trailing slash or '/.' would defeat O_NOFOLLOW on the last component.
    if !raw.starts_with('/')
        || raw[1..]
            .split('/')
            .any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(Error::new(libc::EINVAL, "--gds-ext4-dir requires an absolute non-root directory without traversal or trailing slash"));
    }
    Ok(Some(Path::new(raw)))
}

fn run(args: Args) -> Result<()> {
    let args = normalize_cli_command(args)?;
    let command = args.words.first().map(String::as_str).unwrap_or("help");
    #[cfg(target_os = "linux")]
    if command == "range" {
        return range::command(&args);
    }
    if command == "help" {
        print!("{USAGE}");
        return Ok(());
    }
    if command == "version" {
        println!("dtfs {}", env!("CARGO_PKG_VERSION"));
        return Ok(());
    }
    let local_server = bool_option(&args, "local-server")?;
    let auth_mode = match args.options.get("auth").map(String::as_str) {
        None if local_server => "anonymous",
        None => "token",
        Some(m @ ("token" | "device" | "anonymous")) => m,
        Some(other) => {
            return Err(Error::new(
                libc::EINVAL,
                format!("--auth must be token, device, or anonymous, not {other}"),
            ));
        }
    };
    if args.options.contains_key("auth") && command != "mount" {
        return Err(Error::new(libc::EINVAL, "--auth applies only to mount"));
    }
    let driver = args.opt("driver", "fuse");
    let gds_ext4_dir = kernel_gds_ext4_dir(&args)?;
    if args.options.contains_key("writeback-max-background")
        && (command != "mount" || driver != "fuse")
    {
        return Err(Error::new(
            libc::EINVAL,
            "--writeback-max-background applies only to FUSE mounts",
        ));
    }
    if args.options.contains_key("writeback-queue-bytes")
        && (command != "mount" || driver != "fuse")
    {
        return Err(Error::new(
            libc::EINVAL,
            "--writeback-queue-bytes applies only to FUSE mounts",
        ));
    }
    if command != "mount" || driver != "fuse" {
        if let Some(opt) = FUSE_V2_ALL_OPTIONS.iter().find(|opt| {
            if local_server && command == "mount" && **opt == "cache-dir" {
                return false;
            }
            args.options.contains_key(**opt)
        }) {
            return Err(Error::new(
                libc::EINVAL,
                format!("--{opt} applies only to FUSE mounts"),
            ));
        }
    }
    if command != "mount"
        && [
            "kernel-data-server",
            "exclusive",
            "local-meta",
            "sock-buf-bytes",
            "dirty-age-ms",
            "clean-page-target-bytes",
            "meta-batch",
            "report-fstype",
            "statfs-usage",
            "fsync",
            "root-ino",
        ]
        .iter()
        .any(|option| args.options.contains_key(*option))
    {
        return Err(Error::new(
            libc::EINVAL,
            "kernel mount options apply only to mount",
        ));
    }
    // Command-scoped pointers/switch: each is refused on verbs that do not
    // consume it instead of being silently ignored.
    if command != "mount" && args.options.contains_key("snap-admin") {
        return Err(Error::new(
            libc::EINVAL,
            "--snap-admin applies only to mount",
        ));
    }
    if command != "snapshot" && args.options.contains_key("admin-socket") {
        return Err(Error::new(
            libc::EINVAL,
            "--admin-socket applies only to snapshot control",
        ));
    }
    if !matches!(command, "snapshot" | "contract") && args.options.contains_key("mount") {
        return Err(Error::new(
            libc::EINVAL,
            "--mount applies only to snapshot and contract",
        ));
    }
    if command != "contract" && args.options.contains_key("json") {
        return Err(Error::new(
            libc::EINVAL,
            "--json applies only to contract",
        ));
    }
    if command != "unmount" && args.options.contains_key("lazy") {
        return Err(Error::new(
            libc::EINVAL,
            "--lazy applies only to unmount",
        ));
    }
    if args.options.contains_key("peer-page-pack-coalescing")
        && (command != "mount"
            || driver != "fuse"
            || args.options.get("data-transport").map(String::as_str)
                != Some("peer-page-write-rw-batch-http"))
    {
        return Err(Error::new(
            libc::EINVAL,
            "--peer-page-pack-coalescing requires the peer page write FUSE transport",
        ));
    }
    if command == "unmount" {
        let lazy = bool_option(&args, "lazy")?;
        let path = normalize_mount_path_without_stat(Path::new(args.word(1)?));
        let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").map_err(ioerror)?;
        let kind = kernel::mount_type(&mountinfo, &path.to_string_lossy())
            .ok_or_else(|| Error::new(libc::EINVAL, "target is not a DTFS mount"))?;
        if kind == "dtfs" {
            return kernel::unmount_with_flags(&path, lazy);
        }
        if kind != "fuse.dtfs" {
            return Err(Error::new(
                libc::EINVAL,
                "refusing to unmount a foreign filesystem",
            ));
        }
        return unmount_fuse(&path, lazy);
    }
    if command == "mount" && driver != "fuse" && driver != "kernel" {
        return Err(Error::new(libc::EINVAL, "--driver must be fuse or kernel"));
    }
    if command == "mount"
        && driver == "kernel"
        && !local_server
        && auth_mode == "token"
        && !args.options.contains_key("token-file")
    {
        return Err(Error::new(
            libc::EINVAL,
            "kernel mount requires --token-file; environment token is not accepted",
        ));
    }
    let mut token_file = args
        .options
        .get("token-file")
        .map(File::open)
        .transpose()
        .map_err(ioerror)?;
    let mut token = if let Some(f) = token_file.as_mut() {
        let mut token = String::new();
        (&mut *f)
            .take(8193)
            .read_to_string(&mut token)
            .map_err(ioerror)?;
        if token.len() > 8192 {
            return Err(Error::new(libc::EFBIG, "token file exceeds limit"));
        }
        f.seek(SeekFrom::Start(0)).map_err(ioerror)?;
        token.trim_end_matches(['\r', '\n']).to_owned()
    } else if auth_mode == "anonymous" {
        String::new()
    } else {
        env::var("DTFS_TOKEN").unwrap_or_default()
    };
    let endpoint = args
        .options
        .get("endpoint")
        .cloned()
        .or_else(|| env::var("DTFS_ENDPOINT").ok())
        .unwrap_or_else(|| "http://127.0.0.1:9840".into());
    let auth_timeout = Duration::from_secs(args.number("timeout-seconds", 30)?);

    // v0.3.0 Logto OIDC Device Authorization & PAT lifecycle commands.
    match command {
        "login" => {
            let prefix = args.opt("prefix", "/");
            let readonly = bool_option(&args, "readonly")?;
            let ttl_secs = match args.options.get("ttl") {
                Some(raw) => dtfs_client::auth::parse_ttl_secs(raw)?,
                None => dtfs_client::auth::DEFAULT_PAT_TTL_SECS,
            };
            let creds_path = dtfs_client::auth::default_credentials_path()?;
            let cred = dtfs_client::auth::interactive_device_login(
                &endpoint,
                &prefix,
                readonly,
                ttl_secs,
                args.options.get("oidc-issuer").map(String::as_str),
                &creds_path,
                auth_timeout,
                print_device_auth_prompt,
            )?;
            if let Some(token_out) = args.options.get("token-out") {
                let mut payload = cred.token.as_bytes().to_vec();
                payload.push(b'\n');
                dtfs_client::auth::write_secret_file_atomic(Path::new(token_out), &payload)?;
            }
            return output(json!({
                "status": "authenticated",
                "endpoint": cred.endpoint,
                "prefix": cred.prefix,
                "readonly": cred.readonly,
                "token_id": cred.token_id,
                "expires_at": cred.expires_at,
                "subject": cred.subject,
                "credentials_path": creds_path.display().to_string(),
                "token_out": args.options.get("token-out"),
            }));
        }
        "logout" => {
            let creds_path = dtfs_client::auth::default_credentials_path()?;
            let removed = dtfs_client::auth::remove_credential_atomic(&creds_path, &endpoint)?;
            return output(json!({
                "endpoint": dtfs_client::auth::normalize_endpoint_key(&endpoint),
                "removed": removed,
                "credentials_path": creds_path.display().to_string(),
            }));
        }
        "whoami" => {
            let bearer = resolve_bearer_token_with_store(&token, &endpoint)?;
            let info = dtfs_client::auth::whoami(&endpoint, &bearer, auth_timeout)?;
            return output(info);
        }
        "token" => {
            let verb = args.word(1)?;
            let bearer = resolve_bearer_token_with_store(&token, &endpoint)?;
            return match verb {
                "create" => {
                    let prefix = args.opt("prefix", "/");
                    let readonly = bool_option(&args, "readonly")?;
                    let ttl_secs = match args.options.get("ttl") {
                        Some(raw) => dtfs_client::auth::parse_ttl_secs(raw)?,
                        None => dtfs_client::auth::DEFAULT_PAT_TTL_SECS,
                    };
                    let created = dtfs_client::auth::token_create(
                        &endpoint,
                        &bearer,
                        &prefix,
                        readonly,
                        ttl_secs,
                        args.options.get("name").map(String::as_str),
                        auth_timeout,
                    )?;
                    if let (Some(token_out), Some(raw_tok)) = (
                        args.options.get("token-out"),
                        created.get("token").and_then(Value::as_str),
                    ) {
                        let mut payload = raw_tok.as_bytes().to_vec();
                        payload.push(b'\n');
                        dtfs_client::auth::write_secret_file_atomic(
                            Path::new(token_out),
                            &payload,
                        )?;
                    }
                    output(created)
                }
                "list" => output(dtfs_client::auth::token_list(
                    &endpoint,
                    &bearer,
                    auth_timeout,
                )?),
                "revoke" => {
                    let token_id = args
                        .options
                        .get("token-id")
                        .map(String::as_str)
                        .or_else(|| args.words.get(2).map(String::as_str))
                        .ok_or_else(|| {
                            Error::new(
                                libc::EINVAL,
                                "token revoke requires TOKEN_ID (or --token-id)",
                            )
                        })?;
                    output(dtfs_client::auth::token_revoke(
                        &endpoint,
                        &bearer,
                        token_id,
                        auth_timeout,
                    )?)
                }
                other => Err(Error::new(
                    libc::EINVAL,
                    format!("token requires create, list, or revoke, not {other:?}"),
                )),
            };
        }
        _ => {}
    }

    // `dtfs mount --auth device`: reuse cached PAT covering `--root` or run interactive Device Flow.
    let mut _ephemeral_device_token_file: Option<EphemeralTokenFile> = None;
    if command == "mount" && auth_mode == "device" {
        let mount_root = validate_mount_root(&args.opt("root", "/"))?;
        let read_only = bool_option_default(&args, "read-only", gds_ext4_dir.is_some())?;
        let creds_path = dtfs_client::auth::default_credentials_path()?;
        let cred = match dtfs_client::auth::load_valid_credential_for_mount(
            &creds_path,
            &endpoint,
            &mount_root,
            !read_only,
        )? {
            Some(cached) => cached,
            None => {
                let ttl_secs = match args.options.get("ttl") {
                    Some(raw) => dtfs_client::auth::parse_ttl_secs(raw)?,
                    None => dtfs_client::auth::DEFAULT_PAT_TTL_SECS,
                };
                dtfs_client::auth::interactive_device_login(
                    &endpoint,
                    &mount_root,
                    read_only,
                    ttl_secs,
                    args.options.get("oidc-issuer").map(String::as_str),
                    &creds_path,
                    auth_timeout,
                    print_device_auth_prompt,
                )?
            }
        };
        token = cred.token;
        if driver == "kernel" && token_file.is_none() {
            let eph = EphemeralTokenFile::create(&token)?;
            _ephemeral_device_token_file = Some(eph);
        }
    }
    if args.options.contains_key("data-transport") && (command != "mount" || driver != "fuse") {
        return Err(Error::new(
            libc::EINVAL,
            "--data-transport applies only to FUSE mounts",
        ));
    }
    let fuse_mount = command == "mount" && driver == "fuse";
    if (args.options.contains_key("rpc-endpoint")
        || args.options.contains_key("rpc-concurrency")
        || args.options.contains_key("rpc-connections"))
        && !fuse_mount
    {
        return Err(Error::new(
            libc::EINVAL,
            "--rpc-endpoint/--rpc-concurrency/--rpc-connections apply only to FUSE mounts",
        ));
    }
    let rpc_endpoint = args.opt("rpc-endpoint", dtfs_client::DEFAULT_RPC_ENDPOINT);
    if rpc_endpoint.is_empty() || rpc_endpoint.len() > 512 {
        return Err(Error::new(libc::EINVAL, "invalid --rpc-endpoint"));
    }
    let rpc_concurrency = args.number(
        "rpc-concurrency",
        dtfs_client::DEFAULT_RPC_CONCURRENCY as u64,
    )?;
    if !(1..=1024).contains(&rpc_concurrency) {
        return Err(Error::new(
            libc::EINVAL,
            "--rpc-concurrency must be 1..=1024",
        ));
    }
    let rpc_connections = args.number(
        "rpc-connections",
        dtfs_client::DEFAULT_RPC_CONNECTIONS as u64,
    )?;
    if !(1..=64).contains(&rpc_connections) {
        return Err(Error::new(libc::EINVAL, "--rpc-connections must be 1..=64"));
    }
    // FUSE metadata goes over protobuf gRPC and file data over the raw binary
    // endpoints; the JSON transport is only for admin/CLI tools.
    let transport = args.opt(
        "data-transport",
        // Node measurements (r7) showed the batched raw transport regressing
        // 4K mixed working sets, so the default stays on plain raw; batching is
        // opt-in per workload via raw-rw-batch-http.
        if fuse_mount { "raw-http" } else { "json" },
    );
    if fuse_mount && transport == "json" {
        return Err(Error::new(
            libc::EINVAL,
            "FUSE metadata uses the protobuf gRPC transport and file data uses raw binary endpoints; --data-transport=json is not allowed (JSON is admin/CLI only)",
        ));
    }
    let peer_page_writes = transport == "peer-page-write-rw-batch-http";
    let peer_page_pack_coalescing = match args
        .options
        .get("peer-page-pack-coalescing")
        .map(String::as_str)
    {
        None | Some("false") => false,
        Some("true") => true,
        Some(_) => {
            return Err(Error::new(
                libc::EINVAL,
                "--peer-page-pack-coalescing must be true or false",
            ))
        }
    };
    let raw_write_batch = matches!(
        transport.as_str(),
        "raw-rw-batch-http" | "peer-write-rw-batch-http" | "peer-page-write-rw-batch-http"
    );
    let (raw_http_io, raw_read_batch, peer_reads, peer_writes) = match transport.as_str() {
        "json" => (false, false, false, false),
        "raw-http" => (true, false, false, false),
        "raw-batch-http" | "raw-rw-batch-http" => (true, true, false, false),
        transport @ ("peer-http"
        | "peer-write-http"
        | "peer-batch-http"
        | "peer-write-batch-http"
        | "peer-write-rw-batch-http"
        | "peer-page-write-rw-batch-http") => {
            #[cfg(feature = "fuse")]
            {
                if !matches!(
                    fuse_cache_profile(&args)?,
                    dtfs_fuse::CacheProfile::IsolatedWriteback { .. }
                ) {
                    return Err(Error::new(
                        libc::EINVAL,
                        "peer transport requires an isolated-writeback FUSE workspace",
                    ));
                }
            }
            #[cfg(not(feature = "fuse"))]
            {
                return Err(Error::new(
                    libc::ENOSYS,
                    "peer FUSE transport requires a FUSE-enabled dtfs binary",
                ));
            }
            (
                true,
                matches!(
                    transport,
                    "peer-batch-http"
                        | "peer-write-batch-http"
                        | "peer-write-rw-batch-http"
                        | "peer-page-write-rw-batch-http"
                ),
                true,
                matches!(
                    transport,
                    "peer-write-http"
                        | "peer-write-batch-http"
                        | "peer-write-rw-batch-http"
                        | "peer-page-write-rw-batch-http"
                ),
            )
        }
        _ => return Err(Error::new(libc::EINVAL, "unknown data transport")),
    };
    let proto_token = token.clone();
    let usage_token = token.clone();
    let timeout_seconds = args.number("timeout-seconds", 30)?;
    // The kernel driver has its own cache_disk_* mount options; the FUSE
    // option family (which requires --cache-disk PATH for any sub-option)
    // must not pre-validate a kernel mount's node-level defaults.
    let kernel_mount = command == "mount" && driver == "kernel";
    let config = Config {
        raw_http_io,
        raw_read_batch,
        raw_write_batch,
        peer_reads,
        peer_page_reads: match args.options.get("peer-page-reads").map(String::as_str) {
            None => peer_page_writes,
            Some(value) if command == "mount" && driver == "fuse" && peer_reads => match value {
                "true" => true,
                "false" => false,
                _ => {
                    return Err(Error::new(
                        libc::EINVAL,
                        "--peer-page-reads must be true or false",
                    ))
                }
            },
            Some(_) => {
                return Err(Error::new(
                    libc::EINVAL,
                    "--peer-page-reads requires a peer FUSE transport",
                ))
            }
        },
        peer_writes,
        peer_page_writes,
        peer_page_pack_coalescing,
        endpoints: endpoint.split(',').map(str::to_owned).collect(),
        token,
        timeout: Duration::from_secs(timeout_seconds),
        // B12 2026-11-19: an idle pruner / handover park can RST a pooled
        // connection at any time. Idempotent CLI queries (stat/ls/read/
        // usage/status/acl get/snapshot list+stat, and the du/df DTF1
        // USAGE path) reconnect and resend inside the --timeout-seconds
        // budget; namespace mutations keep one-shot semantics (the server
        // does not dedupe request ids).
        rpc_retry: RpcRetry {
            retries: MAX_IDEMPOTENT_RETRIES,
            budget: Duration::from_secs(timeout_seconds),
        },
        // Zero means "derive from --cache-percent of node memory"; a nonzero
        // value is an absolute cap that the percentage still bounds.
        cache_bytes: checked_usize(args.number("cache-bytes", 0)?)?,
        cache_percent: {
            let percent = args.number("cache-percent", 10)?;
            if !(1..=90).contains(&percent) {
                return Err(Error::new(libc::EINVAL, "--cache-percent must be 1..=90"));
            }
            percent as u32
        },
        max_inflight: checked_usize(args.number("max-inflight", 16)?)?,
        read_bits_per_second: args
            .options
            .get("read-bps")
            .map(|_| args.number("read-bps", 0))
            .transpose()?,
        write_bits_per_second: args
            .options
            .get("write-bps")
            .map(|_| args.number("write-bps", 0))
            .transpose()?,
        // Client-local ephemeral-disk read cache (prd/local-disk-cache.md).
        // Kernel mounts translate their subset into cache_disk_* mount
        // options below; the FUSE store configuration is not built for them.
        local_disk_cache: if kernel_mount {
            None
        } else {
            LocalDiskCacheConfig::from_options(&args.options)?
        },
        ..Config::default()
    };
    #[cfg(feature = "fuse")]
    let writeback_background =
        fuse_writeback_background(&args, raw_read_batch, config.max_inflight)?;
    let peer_page_reads = config.peer_page_reads;
    let peer_probe_config = peer_page_writes.then(|| config.clone());
    if command == "mount" && driver == "kernel" {
        if [
            "allow-other",
            "cache-profile",
            "metadata-ttl-ms",
            // Node-level module parameters only (prd/local-disk-cache.md
            // Phase 4), and the FUSE-only metadata tier: refused explicitly,
            // never silently ignored.
            "cache-disk-block-bytes",
            "cache-disk-min-free-bytes",
            "cache-disk-meta-bytes",
            "prefetch",
            "prefetch-meta-ttl-ms",
            "prefetch-wait-ms",
            "prefetch-timeout-ms",
            "prefetch-max-blob-bytes",
            "prefetch-max-file-bytes",
            "prefetch-cache-bytes",
        ]
        .iter()
        .any(|option| args.options.contains_key(*option))
        {
            return Err(Error::new(libc::EINVAL, "FUSE-only mount option"));
        }
        let cache_disk = kernel_cache_disk_options(&args)?;
        kernel::ensure_registered()?;
        let server = if local_server {
            match args.options.get("kernel-server") {
                Some(raw) => kernel::endpoint(raw)?,
                None => std::net::SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 0),
            }
        } else {
            let raw = args.options.get("kernel-server").ok_or_else(|| {
                Error::new(
                    libc::EINVAL,
                    "--kernel-server IPv4:port is required; HTTP port is not reused",
                )
            })?;
            kernel::endpoint(raw)?
        };
        let data_server = args
            .options
            .get("kernel-data-server")
            .map(|raw| kernel::endpoint(raw))
            .transpose()?;
        // A01-C3: when --endpoint is present the mount owner can learn the
        // server write policy. A kernel client left at the durable default
        // against an fsync=memory server receives memory-visible FSYNC
        // replies and no checkpoint barrier, so say so instead of pretending
        // durability. The kernel option set cannot carry the fact
        // (show_options only emits options the module knows), so the notice
        // goes to the mount helper log like the explicit-fsync notice below.
        let server_policy = if args.options.contains_key("endpoint") {
            match Client::new(config.clone())
                .and_then(|probe| probe.rpc_idempotent("status", json!({})))
            {
                Ok(status) => status
                    .get("fsync_policy")
                    .and_then(Value::as_str)
                    .map(str::to_owned),
                Err(error) => {
                    eprintln!(
                        "dtfs: cannot read the server fsync policy for this kernel mount: {error}"
                    );
                    None
                }
            }
        } else {
            None
        };
        // The kernel mount speaks DTF1 directly and never contacts the HTTP
        // control plane: --root-ino names the server inode to mount (default
        // 1, the server root).  --root is the FUSE-style path selector and
        // still needs the HTTP endpoint when used; they are alternatives.
        let root_ino = kernel_root_ino(&args, |root| {
            let root = Client::new(config.clone())?.stat_idempotent(root)?;
            if root.kind != "dir" {
                return Err(Error::new(
                    libc::ENOTDIR,
                    "native mount root must be a directory",
                ));
            }
            Ok(root.ino)
        })?;
        let mut mount_options = kernel::MountOptions {
            cache_bytes: 0,
            rpc_slots: args.number(
                "rpc-slots",
                args.number("max-inflight", kernel::DEFAULT_RPC_SLOTS)?,
            )?,
            sock_buf_bytes: args.number("sock-buf-bytes", kernel::DEFAULT_SOCK_BUF_BYTES)?,
            exclusive: bool_option(&args, "exclusive")?,
            local_meta: local_meta_option(&args)?,
            dirty_age_ms: args.number("dirty-age-ms", kernel::DEFAULT_DIRTY_AGE_MS)?,
            clean_page_target_bytes: args
                .options
                .get("clean-page-target-bytes")
                .map(|_| args.number("clean-page-target-bytes", 0))
                .transpose()?,
            meta_batch: meta_batch_option(&args)?,
            read_bps: args
                .options
                .get("read-bps")
                .map(|_| args.number("read-bps", 0))
                .transpose()?,
            write_bps: args
                .options
                .get("write-bps")
                .map(|_| args.number("write-bps", 0))
                .transpose()?,
            report_fstype: args.options.get("report-fstype").cloned(),
            cache_disk,
            data_server,
            statfs_usage: args.options.get("statfs-usage").cloned(),
            transport_local: local_server,
            max_dirty_bytes: args
                .options
                .get("max-dirty-bytes")
                .map(|_| args.number("max-dirty-bytes", 0))
                .transpose()?,
            max_cached_inodes: args
                .options
                .get("max-cached-inodes")
                .map(|_| args.number("max-cached-inodes", 0))
                .transpose()?,
            max_open_files: args
                .options
                .get("max-open-files")
                .map(|_| args.number("max-open-files", 0))
                .transpose()?,
            read_iops: args
                .options
                .get("max-read-iops")
                .map(|_| args.number("max-read-iops", 0))
                .transpose()?,
            write_iops: args
                .options
                .get("max-write-iops")
                .map(|_| args.number("max-write-iops", 0))
                .transpose()?,
            meta_iops: args
                .options
                .get("max-meta-iops")
                .map(|_| args.number("max-meta-iops", 0))
                .transpose()?,
            read_bytes_per_sec: args
                .options
                .get("max-read-bps")
                .map(|_| args.number("max-read-bps", 0))
                .transpose()?,
            write_bytes_per_sec: args
                .options
                .get("max-write-bps")
                .map(|_| args.number("max-write-bps", 0))
                .transpose()?,
            quota_bytes: args
                .options
                .get("quota-bytes")
                .map(|_| args.number("quota-bytes", 0))
                .transpose()?,
            quota_inodes: args
                .options
                .get("quota-files")
                .map(|_| args.number("quota-files", 0))
                .transpose()?,
            fsync_memory: match args.options.get("fsync").map(String::as_str) {
                None => false,
                Some("durable") => {
                    // Explicit durable is the default semantics; state it so
                    // an old application (or a gate) can SEE that the option
                    // was honoured instead of silently normalized away
                    // (A01-C3: explicit fsync=durable must warn or refuse,
                    // never be silently accepted).  The kernel parser emits
                    // its own notice for direct mounts.
                    eprintln!(
                        "dtfs: mount option fsync=durable is explicit: fsync \
                         completes the server durable barrier (durable is the \
                         default; acknowledged so old applications can see it)"
                    );
                    false
                }
                Some("memory") => true,
                Some(other) => {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!("--fsync must be memory or durable, not {other}"),
                    ))
                }
            },
        };
        if !mount_options.fsync_memory && server_policy.as_deref() == Some("memory") {
            eprintln!(
                "dtfs: warning: server fsync=memory weakens the requested durable fsync \
                 barrier for this kernel mount (fsync acknowledges server memory only, \
                 not a checkpoint)"
            );
        }
        eprintln!(
            "dtfs: mount contract: driver=kernel fsync={} claim={} cache_profile={} \
             write_ack=local-page-cache server_fsync={}",
            if mount_options.fsync_memory {
                "memory"
            } else {
                "durable"
            },
            if mount_options.exclusive {
                "exclusive"
            } else {
                "shared"
            },
            if mount_options.fsync_memory && mount_options.exclusive {
                "kernel-local-first"
            } else {
                "kernel-page-cache"
            },
            server_policy.as_deref().unwrap_or("unknown"),
        );
        // The kernel `cache_bytes` is the single client memory cap (page
        // cache + transport + dedup cache).  Without an explicit --cache-bytes,
        // derive it from --cache-percent of the node's RAM (default 10%),
        // matching the kernel default for mounts that omit the option; the
        // kernel auto-fits transport buffers and rejects caps below its floor
        // with the exact number.
        mount_options.cache_bytes = match args.options.get("cache-bytes") {
            Some(_) => args.number("cache-bytes", 0)?,
            None => kernel::default_cache_bytes_from_ram(args.number("cache-percent", 10)?)?,
        };
        let effective_token_file = token_file
            .as_ref()
            .or_else(|| _ephemeral_device_token_file.as_ref().map(|e| &e.file));
        return kernel::mount_optional_token(
            server,
            effective_token_file,
            root_ino,
            Path::new(args.word(1)?),
            &mount_options,
            bool_option_default(&args, "read-only", gds_ext4_dir.is_some())?,
            gds_ext4_dir,
        );
    }
    // du/df answer from the mount's own statvfs and the kernel server's
    // cached USAGE op; they never need the HTTP control plane.
    if command == "df" {
        return usage::df(&args, &usage_token);
    }
    let client = Client::new(config)?;
    if command == "du" {
        return usage::du(&args, &usage_token, Some(&client));
    }
    // FUSE negotiates the raw data capabilities over the protobuf Status RPC
    // (JSON metadata is forbidden for FUSE); other commands keep the JSON
    // admin probe.
    // Snapshot control goes through the local admin socket or the metadata
    // registry; it never needs the raw data-plane capability probe, and the
    // probe must not make `snapshot ... --local` fail while the data network
    // is cut (prd/snapshot-local-clone.md §4.1).
    if raw_http_io && !fuse_mount && command != "snapshot" {
        let status = client.rpc_idempotent("status", json!({}))?;
        if status["raw_http_io"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "server does not advertise raw HTTP IO",
            ));
        }
        if raw_read_batch && !peer_reads && status["raw_read_batch"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "authority does not advertise raw read batches",
            ));
        }
        if raw_write_batch && status["raw_write_batch"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "authority does not advertise raw write batches",
            ));
        }
        if peer_reads && status["peer_read_plans"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "authority does not advertise peer read layouts",
            ));
        }
        if peer_page_reads && status["peer_page_reads"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "authority does not advertise peer page reads",
            ));
        }
        if raw_read_batch && peer_reads && status["peer_read_batch"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "authority does not advertise peer read batches",
            ));
        }
        if peer_writes && status["peer_write_commit"] != true {
            return Err(Error::new(
                libc::EOPNOTSUPP,
                "authority does not advertise peer write commits",
            ));
        }
        if let Some(probe_config) = peer_probe_config {
            if status["peer_page_pack_commit"] != true {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "authority does not advertise peer page pack commits",
                ));
            }
            if peer_page_pack_coalescing && status["peer_page_pack_shared_commit"] != true {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "authority does not advertise shared page pack commits",
                ));
            }
            let scope = status["peer_write_scope"]
                .as_str()
                .filter(|scope| !scope.is_empty())
                .ok_or_else(|| Error::new(libc::EPROTO, "authority peer write scope missing"))?;
            // Capability connections must not become the mounted client's
            // first data sockets, which are observed by the NIC sampler.
            let probe = Client::new(probe_config)?;
            for (index, origin) in endpoint.split(',').enumerate().skip(1) {
                let peer = probe.rpc_idempotent_to(index, "status", json!({}))?;
                if peer["peer_page_pack_stage"] != true
                    || peer["peer_data_only"] != true
                    || peer["peer_write_stage"] != true
                    || peer["peer_write_endpoint"].as_str() != Some(origin)
                    || peer["peer_write_scope"].as_str() != Some(scope)
                {
                    return Err(Error::new(
                        libc::EOPNOTSUPP,
                        "peer page pack stage role, origin or scope differs",
                    ));
                }
                if peer_page_pack_coalescing && peer["peer_page_pack_shared_stage"] != true {
                    return Err(Error::new(
                        libc::EOPNOTSUPP,
                        "data peer does not advertise shared page pack staging",
                    ));
                }
            }
        }
    }
    match command {
        "mount" => {
            if args.options.contains_key("kernel-server")
                || args.options.contains_key("kernel-data-server")
                || args.options.contains_key("rpc-slots")
                || args.options.contains_key("root-ino")
                || args.options.contains_key("sock-buf-bytes")
                || args.options.contains_key("local-meta")
                || args.options.contains_key("dirty-age-ms")
                || args.options.contains_key("clean-page-target-bytes")
                || args.options.contains_key("meta-batch")
                || args.options.contains_key("report-fstype")
                || args.options.contains_key("fsync")
            {
                return Err(Error::new(
                    libc::EINVAL,
                    "kernel-only options cannot be used with FUSE",
                ));
            }
            #[cfg(not(feature = "fuse"))]
            {
                let _ = (
                    proto_token,
                    rpc_endpoint,
                    rpc_connections,
                    rpc_concurrency,
                    timeout_seconds,
                    raw_read_batch,
                    raw_write_batch,
                    peer_reads,
                );
                return Err(Error::new(
                    libc::ENOSYS,
                    "FUSE mount support is not compiled into this kernel-only dtfs binary; install the dtfs-csi-fuse driver image to use --driver fuse",
                ));
            }
            #[cfg(feature = "fuse")]
            {
            let engine_hint = parse_fuse_engine_hint(&args)?;
            let exclusive = bool_option(&args, "exclusive")?;
            let allow_weakened_fsync = bool_option(&args, "allow-weakened-fsync")?;
            let allow_other = bool_option(&args, "allow-other")?;

            let has_explicit_legacy_writeback = args.options.contains_key("writeback-flush-ms")
                || args.options.contains_key("writeback-queue-bytes")
                || args.options.contains_key("writeback-max-background");

            let (selected_engine, prefetched_policy, status_probe_err) = match engine_hint {
                FuseEngineHint::ExplicitLegacy => (SelectedFuseEngine::Legacy, None, None),
                FuseEngineHint::ExplicitV2(mode) => (SelectedFuseEngine::V2(mode), None, None),
                FuseEngineHint::Auto => match client.rpc_idempotent("status", json!({})) {
                    Ok(status) => {
                        let metadata_only =
                            status.get("metadata_only").and_then(Value::as_bool) == Some(true);
                        if has_explicit_legacy_writeback {
                            if metadata_only {
                                return Err(Error::new(
                                    libc::EINVAL,
                                    "server runs in metadata_only mode (Direct-BOS FUSE v2 required), \
                                     which is incompatible with legacy writeback flags (--writeback-flush-ms / \
                                     --writeback-queue-bytes / --writeback-max-background); drop those flags \
                                     or use FUSE v2 tuning flags (--flush-interval-ms / --flush-dirty-bytes / --fuse-max-background)",
                                ));
                            }
                            (SelectedFuseEngine::Legacy, Some(status), None)
                        } else {
                            let engine = select_auto_fuse_engine(Some(&status));
                            (engine, Some(status), None)
                        }
                    }
                    Err(err) if err.code == libc::EACCES || err.code == libc::EPERM => {
                        return Err(err);
                    }
                    Err(err) => {
                        eprintln!(
                            "dtfs: warning: status probe to {endpoint} failed during FUSE engine auto-detection: {err}"
                        );
                        (SelectedFuseEngine::Legacy, None, Some(err))
                    }
                },
            };

            if let SelectedFuseEngine::V2(data_plane_mode) = selected_engine {
                let ignored_legacy = ignored_legacy_flags_for_v2(&args);
                if !ignored_legacy.is_empty() {
                    let flags = ignored_legacy
                        .iter()
                        .map(|opt| format!("--{opt}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    eprintln!(
                        "dtfs: warning: legacy FUSE option(s) {flags} are ignored by FUSE v2 (Direct-BOS); \
                         use FUSE v2 flags (--cache-dir, --ram-write-bytes, --ram-read-bytes, --disk-cache-bytes, etc.)"
                    );
                }
                let mountpoint = Path::new(args.word(1)?);
                let mut cfg = build_fuse_v2_config(
                    &args,
                    &endpoint,
                    &rpc_endpoint,
                    proto_token,
                    mountpoint,
                    data_plane_mode,
                    exclusive,
                    allow_other,
                    timeout_seconds,
                )?;
                let policy = if cfg.local_server_lib.is_some() {
                    None
                } else {
                    prefetched_policy.or_else(|| client.rpc_idempotent("status", json!({})).ok())
                };
                if cfg.local_server_lib.is_none() && !args.options.contains_key("rpc-endpoint") {
                    let (resolved_rpc, rpc_warning) =
                        resolve_default_rpc_endpoint(None, &endpoint, policy.as_ref());
                    if let Some(warning) = rpc_warning {
                        eprintln!("{warning}");
                    }
                    cfg.meta_grpc_endpoint = normalize_rpc_endpoint(&resolved_rpc)?;
                }
                let server_fsync = policy
                    .as_ref()
                    .and_then(|status| status.get("fsync_policy"))
                    .and_then(Value::as_str)
                    .map(str::to_owned);
                cfg.fsync_memory =
                    check_server_fsync(server_fsync.as_deref(), allow_weakened_fsync)?;
                let interfaces: Vec<String> = policy
                    .as_ref()
                    .and_then(|status| status.get("capabilities"))
                    .and_then(Value::as_array)
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|item| item.as_str().map(str::to_owned))
                            .collect()
                    })
                    .unwrap_or_default();
                let _cache_lock = if matches!(
                    cfg.data_plane_mode,
                    dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded
                ) {
                    Some(acquire_v2_cache_dir_lock(Path::new(
                        &cfg.clientd_config.cache_dir,
                    ))?)
                } else {
                    None
                };
                let (contract_line, contract_doc) =
                    build_v2_mount_contract(&cfg, server_fsync, interfaces);
                let _contract_guard =
                    publish_v2_mount_contract(mountpoint, &contract_line, &contract_doc);
                drop(client);
                return dtfs_fuse::v2::fs::mount_v2_daemon(cfg).map_err(|e| Error::new(e.code, e.message));
            }

            if args.options.contains_key("read-only") {
                return Err(Error::new(
                    libc::EINVAL,
                    "kernel-only options cannot be used with FUSE",
                ));
            }
            let cache_profile = fuse_cache_profile(&args)?;
            let flush_window = {
                let requested = args.options.contains_key("writeback-flush-ms");
                let millis = args.number("writeback-flush-ms", 4)?;
                if requested
                    && !matches!(
                        cache_profile,
                        dtfs_fuse::CacheProfile::IsolatedWriteback { .. }
                    )
                {
                    return Err(Error::new(
                        libc::EINVAL,
                        "--writeback-flush-ms requires --cache-profile=isolated-writeback",
                    ));
                }
                if !(1..=100).contains(&millis) {
                    return Err(Error::new(
                        libc::EINVAL,
                        "--writeback-flush-ms must be 1..=100",
                    ));
                }
                Some(Duration::from_millis(millis))
            };
            // `--writeback-queue-bytes` (QA-001 B10): the writeback queue cap
            // defaults to the derived 64 MiB budget and may be raised up to the
            // card's 256 MiB unpublished-overlay envelope. Clamp rather than
            // reject out-of-range values; a non-numeric value is still EINVAL.
            let queue_bytes = if args.options.contains_key("writeback-queue-bytes") {
                if !matches!(
                    cache_profile,
                    dtfs_fuse::CacheProfile::IsolatedWriteback { .. }
                ) {
                    return Err(Error::new(
                        libc::EINVAL,
                        "--writeback-queue-bytes requires --cache-profile=isolated-writeback",
                    ));
                }
                Some(dtfs_fuse::clamp_writeback_queue_bytes(checked_usize(
                    args.number("writeback-queue-bytes", 0)?,
                )?))
            } else {
                None
            };
            let claim_mount = fuse_claim_mount(cache_profile, exclusive)?;
            if let Some(err) = status_probe_err {
                return Err(Error::new(
                    err.code,
                    format!(
                        "cannot auto-detect FUSE engine from {endpoint} status RPC: {}; \
                         pass --fuse-engine legacy or --fuse-engine v2 explicitly to bypass auto-detection",
                        err.message
                    ),
                ));
            }
            let effective_rpc_endpoint = if args.options.contains_key("rpc-endpoint") {
                rpc_endpoint.clone()
            } else {
                let (resolved, warning) =
                    resolve_default_rpc_endpoint(None, &endpoint, prefetched_policy.as_ref());
                if let Some(warning) = warning {
                    eprintln!("{warning}");
                }
                resolved
            };
            let meta = std::sync::Arc::new(dtfs_client::FuseClient::connect(
                &effective_rpc_endpoint,
                proto_token,
                checked_usize(rpc_connections)?,
                checked_usize(rpc_concurrency)?,
                Duration::from_secs(args.number("timeout-seconds", 30)?),
            )?);
            let status = meta.status()?;
            if status.raw_http_io != true {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "server does not advertise raw HTTP IO",
                ));
            }
            if raw_read_batch && !peer_reads && status.raw_read_batch != true {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "authority does not advertise raw read batches",
                ));
            }
            if raw_write_batch && status.raw_write_batch != true {
                return Err(Error::new(
                    libc::EOPNOTSUPP,
                    "authority does not advertise raw write batches",
                ));
            }
            // A01 S2/S3: read the server's write policy and interface list
            // before mount(2). Every FUSE cache profile keeps a durable fsync
            // barrier, so an fsync=memory server silently weakens the
            // contract an application believes it has (A01-C3).
            let policy =
                prefetched_policy.or_else(|| client.rpc_idempotent("status", json!({})).ok());
            let server_fsync = policy
                .as_ref()
                .and_then(|status| status.get("fsync_policy"))
                .and_then(Value::as_str)
                .map(str::to_owned);
            let _ = check_server_fsync(server_fsync.as_deref(), allow_weakened_fsync)?;
            let interfaces: Vec<String> = policy
                .as_ref()
                .and_then(|status| status.get("capabilities"))
                .and_then(Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| item.as_str().map(str::to_owned))
                        .collect()
                })
                .unwrap_or_default();
            let prefetch = fuse_prefetch_options(&args)?;
            let mountpoint = Path::new(args.word(1)?);
            let snap_admin = match args.opt("snap-admin", "off").as_str() {
                "off" | "none" => None,
                "auto" => Some(dtfs_fuse::default_snap_admin_socket(mountpoint)),
                path => Some(std::path::PathBuf::from(path)),
            };
            let contract = dtfs_fuse::MountContract {
                driver: "fuse",
                fsync: "durable",
                cache_profile: dtfs_fuse::MountContract::profile_name(cache_profile),
                write_ack: dtfs_fuse::MountContract::write_ack_name(cache_profile),
                exclusive: claim_mount.is_some(),
                server_fsync,
                interfaces,
            };
            dtfs_fuse::mount_with_profile_background_claim_admin_and_contract(
                meta,
                client,
                &args.opt("root", "/"),
                mountpoint,
                checked_usize(args.number("max-entries", 262_144)?)?,
                allow_other,
                cache_profile,
                writeback_background,
                flush_window,
                queue_bytes,
                claim_mount,
                prefetch,
                snap_admin,
                Some(contract),
            )
            }
        }
        "tree-hash" => {
            let parallel = args.number("parallel", 16)?;
            if !(1..=64).contains(&parallel) {
                return Err(Error::new(libc::EINVAL, "--parallel must be 1..=64"));
            }
            output(tree_hash(&client, args.word(1)?, parallel as usize)?)
        }
        "stat" => output(
            serde_json::to_value(client.stat_idempotent(args.word(1)?)?)
                .map_err(|e| Error::new(libc::EIO, e.to_string()))?,
        ),
        "ls" => output(client.rpc_idempotent("list", json!({"path":args.word(1)?}))?),
        "mkdir" => output(client.rpc("mkdir", json!({"path":args.word(1)?,"mode":0o755}))?),
        "rm" => output(client.rpc("unlink", json!({"path":args.word(1)?}))?),
        "rmdir" => output(client.rpc("rmdir", json!({"path":args.word(1)?}))?),
        "clone" | "rename" => output(client.rpc(
            command,
            json!({"source":args.word(1)?,"target":args.word(2)?}),
        )?),
        "sync" => output(client.rpc("fsync", json!({"path":args.word(1)?}))?),
        "status" | "doctor" => output(client.rpc_idempotent("status", json!({}))?),
        "contract" => {
            // A01 S1: read the per-mount contract sidecar the FUSE daemon
            // publishes (see dtfs_fuse::MountContract; /proc/self/mountinfo
            // cannot carry arbitrary FUSE options on libfuse3). --json emits
            // a normalized projection with stable keys for gate consumption;
            // the default output stays the raw sidecar document.
            let json_mode = bool_option(&args, "json")?;
            let mount = args
                .options
                .get("mount")
                .map(String::as_str)
                .or_else(|| args.words.get(1).map(String::as_str))
                .ok_or_else(|| {
                    Error::new(libc::EINVAL, "contract needs --mount PATH (or PATH)")
                })?;
            let primary = default_contract_path(Path::new(mount));
            let (path, value) = match load_mount_contract(&primary) {
                Ok(value) => (primary, value),
                Err(primary_err) if primary_err.code == libc::ENOENT => {
                    let fallback = fallback_contract_path(Path::new(mount));
                    if fallback.exists() {
                        (fallback.clone(), load_mount_contract(&fallback)?)
                    } else {
                        return Err(primary_err);
                    }
                }
                Err(err) => return Err(err),
            };
            if json_mode {
                output(stable_contract_json(&value, &path)?)
            } else {
                output(value)
            }
        }
        "refresh" => output(client.rpc("refresh", json!({}))?),
        "snapshot" => {
            let verb = args.word(1)?;
            // Strict per-verb option surface: an option a verb does not
            // consume is refused with EINVAL plus the usage pointer instead
            // of being silently ignored (audit round 3, CLI surface).
            let allowed: &[&str] = match verb {
                "create" => &["local", "wait-ready", "no-upload"],
                "list" => &["all"],
                "stat" | "delete" => &[],
                "clone" => &["local"],
                "upload" => &["action"],
                other => {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!(
                            "snapshot requires create/list/stat/clone/upload/delete, not {other:?}"
                        ),
                    ))
                }
            };
            for option in ["local", "wait-ready", "no-upload", "all", "action"] {
                if args.options.contains_key(option) && !allowed.contains(&option) {
                    return Err(Error::new(
                        libc::EINVAL,
                        format!("--{option} does not apply to `snapshot {verb}`; see --help"),
                    ));
                }
            }
            // A3-10: a raw string comparison silently selected the
            // server-side variant for any non-"true" spelling (`--local 1`,
            // `yes`, `TRUE`), a different consistency class (the local
            // capture includes the mount's unsent writeback bytes). bool_option
            // rejects those with EINVAL like every adjacent flag.
            let local = bool_option(&args, "local")?;
            match verb {
                "create" => {
                    let path = args.word(2)?;
                    let name = args.word(3)?;
                    // A3-33: --wait-ready applies to the local capture too
                    // (PRD §4.1: `create PATH NAME [--local] [--wait-ready]`)
                    // and to the server-only synchronous variant. Validate
                    // both flags before any socket or RPC work.
                    let wait_ready = bool_option(&args, "wait-ready")?;
                    let no_upload = bool_option(&args, "no-upload")?;
                    if no_upload && !local {
                        return Err(Error::new(
                            libc::EINVAL,
                            "--no-upload starts a local capture paused; pass --local true",
                        ));
                    }
                    reject_host_mount_path(&args, path)?;
                    if local {
                        let target = snap_admin_target(&args, Some(path))?;
                        reject_resolved_host_mount_path(&target, path)?;
                        let socket = match target.socket() {
                            Some(socket) => socket.to_path_buf(),
                            None => {
                                return Err(snap_admin_required_error(
                                    &target,
                                    "snapshot create PATH NAME --local true",
                                ))
                            }
                        };
                        let created = snap_admin_call(
                            &socket,
                            "snap_create",
                            json!({"path": path, "name": name, "start_paused": no_upload}),
                        )?;
                        if wait_ready {
                            let timeout =
                                Duration::from_secs(args.number("timeout-seconds", 30)?);
                            output(wait_local_snapshot_ready(&socket, name, timeout)?)
                        } else {
                            output(created)
                        }
                    } else if wait_ready {
                        let begin = client
                            .rpc("snapshot_begin", json!({"path": path, "name": name}))?;
                        let token = begin["token"].as_str().unwrap_or_default().to_owned();
                        let deadline = std::time::Instant::now()
                            + Duration::from_secs(args.number("timeout-seconds", 30)?);
                        loop {
                            let commit = client.rpc(
                                "snapshot_commit",
                                json!({"name": name, "token": token}),
                            )?;
                            if commit["state"] == "READY" {
                                output(commit)?;
                                break Ok(());
                            }
                            if std::time::Instant::now() >= deadline {
                                break Err(Error::new(libc::ETIMEDOUT, "snapshot not ready"));
                            }
                            std::thread::sleep(Duration::from_millis(100));
                        }
                    } else {
                        output(client.rpc(
                            "snapshot",
                            json!({"path": path, "name": name}),
                        )?)
                    }
                }
                "list" => {
                    let all = bool_option(&args, "all")?;
                    let ready = client.rpc_idempotent("snapshots", json!({}))?;
                    let pending = client.rpc_idempotent("snapshot_list", json!({}))?;
                    let mut merged: Vec<Value> = Vec::new();
                    let mut seen = std::collections::BTreeSet::new();
                    for list in [pending, ready] {
                        if let Some(items) = list.as_array() {
                            for item in items {
                                let state = item["state"].as_str().unwrap_or("READY");
                                if !all && state == "FAILED" {
                                    continue;
                                }
                                let name = item["name"].as_str().unwrap_or_default().to_owned();
                                if seen.insert(name) {
                                    merged.push(item.clone());
                                }
                            }
                        }
                    }
                    output(Value::Array(merged))
                }
                "stat" => {
                    let name = args.word(2)?;
                    // With a local mount the daemon's mirror answers even
                    // while the data network is cut; otherwise the server
                    // registry is authoritative (and carries reports).
                    // A3-2: a name the daemon does not hold locally (a READY
                    // snapshot captured on another node, or any snapshot
                    // after a remount) falls back to the server registry
                    // instead of surfacing the daemon's ENOENT.
                    output(snap_local_then_server(
                        snap_admin_socket(&args, None).as_deref(),
                        "snap_stat",
                        json!({"name": &name}),
                        Duration::from_secs(timeout_seconds),
                        || client.rpc_idempotent("snapshot_status", json!({"name": &name})),
                    )?)
                }
                "clone" => {
                    let name = args.word(2)?;
                    let target = args.word(3)?;
                    reject_host_mount_path(&args, target)?;
                    // B10 item 4: resolve the owning mount deterministically
                    // (explicit pointers, then the DTFS mount containing the
                    // canonicalized TARGET, then the only DTFS mount on the
                    // node) and refuse --local with an explicit reason when
                    // there is no usable admin socket, instead of a bare
                    // ENOENT.
                    let resolved = snap_admin_target(&args, Some(target))?;
                    reject_resolved_host_mount_path(&resolved, target)?;
                    let server = || {
                        client.rpc(
                            "clone",
                            json!({"source":format!("snapshot:{name}"),"target": &target}),
                        )
                    };
                    match resolved.socket() {
                        Some(socket) => output(snap_local_then_server(
                            Some(socket),
                            "snap_clone",
                            json!({"name": &name, "target": &target}),
                            Duration::from_secs(timeout_seconds),
                            server,
                        )?),
                        None if local => Err(snap_admin_required_error(
                            &resolved,
                            "snapshot clone NAME TARGET --local true",
                        )),
                        None => output(server()?),
                    }
                }
                "upload" => {
                    let name = args.word(2)?;
                    let action = snap_upload_action(&args)?;
                    let target = snap_admin_target(&args, None)?;
                    let socket = match target.socket() {
                        Some(socket) => socket.to_path_buf(),
                        None => {
                            return Err(snap_admin_required_error(
                                &target,
                                "snapshot upload NAME",
                            ))
                        }
                    };
                    output(snap_admin_call(
                        &socket,
                        "snap_upload",
                        json!({"name": name, "action": action}),
                    )?)
                }
                "delete" => {
                    let name = args.word(2)?;
                    // A3-2: a READY snapshot registered on the server but
                    // absent from this mount's in-memory map (created on
                    // another node / before a remount) is deletable through
                    // the server registry path.
                    output(snap_local_then_server(
                        snap_admin_socket(&args, None).as_deref(),
                        "snap_delete",
                        json!({"name": &name}),
                        Duration::from_secs(timeout_seconds),
                        || client.rpc("snapshot_delete", json!({"name": &name})),
                    )?)
                }
                _ => Err(Error::new(libc::EINVAL, "unknown snapshot verb")),
            }
        }
        "acl" => match args.word(1)? {
            "get" => output(client.rpc_idempotent("acl_get", json!({"path":args.word(2)?}))?),
            "set" => {
                let f = File::open(args.word(3)?).map_err(ioerror)?;
                let mut bytes = Vec::new();
                f.take(65537).read_to_end(&mut bytes).map_err(ioerror)?;
                if bytes.len() > 65536 {
                    return Err(Error::new(libc::EFBIG, "ACL input exceeds limit"));
                }
                let acl: Value = serde_json::from_slice(&bytes)
                    .map_err(|_| Error::new(libc::EINVAL, "invalid ACL JSON"))?;
                output(client.rpc("acl_set", json!({"path":args.word(2)?,"acl":acl}))?)
            }
            _ => Err(Error::new(libc::EINVAL, "acl requires get/set")),
        },
        "cache" => match args.word(1)? {
            "stats" => {
                let (bytes, entries) = client.cache_usage()?;
                let mut out = json!({"scope":"this-process","bytes":bytes,"entries":entries});
                if let Some(stat) = client.disk_cache_stat() {
                    out["disk"] = json!({
                        "capacity_bytes": stat.capacity_bytes,
                        "used_bytes": stat.used_bytes,
                        "payload_bytes": stat.payload_bytes,
                        "entries": stat.entries,
                        "hits": stat.hits,
                        "misses": stat.misses,
                        "inserted": stat.inserted,
                        "evicted": stat.evicted,
                        "bypassed_full": stat.bypassed_full,
                        "bypassed_error": stat.bypassed_error,
                        "corrupt": stat.corrupt,
                        "direct_bypassed": stat.direct_bypassed,
                    });
                }
                if let Some(peer) = client.peer_read_cache_stat() {
                    // Peer-read hook: hits avoided this many peer data bytes;
                    // the authority read_plan RPC still runs on both paths.
                    out["peer_read"] = json!({
                        "hits": peer.hits,
                        "misses": peer.misses,
                        "bytes_saved": peer.bytes_saved,
                    });
                }
                output(out)
            }
            _ => Err(Error::new(libc::EINVAL, "cache requires stats")),
        },
        "put" => put(&client, args.word(1)?, args.word(2)?),
        "get" => get(&client, args.word(1)?, args.word(2)?),
        _ => Err(Error::new(libc::EINVAL, "unknown command; use --help")),
    }
}
fn put(client: &Client, local: &str, remote: &str) -> Result<()> {
    let mut file = File::open(local).map_err(ioerror)?;
    let source_len = file.metadata().map_err(ioerror)?.len();
    let mut hash = Sha256::new();
    let mut hash_buf = vec![0; MAX_IO];
    loop {
        let n = file.read(&mut hash_buf).map_err(ioerror)?;
        if n == 0 {
            break;
        }
        hash.update(&hash_buf[..n]);
    }
    let digest = format!("{:x}", hash.finalize());
    file.seek(SeekFrom::Start(0)).map_err(ioerror)?;
    match client.rpc(
        "probe_content",
        json!({"path":remote,"digest":digest,"size":source_len}),
    ) {
        Ok(v) if v["match"] == true => {
            client.rpc("fsync", json!({"path":remote}))?;
            return output(json!({"path":remote,"bytes":source_len,"skipped":true,"durable":true}));
        }
        Ok(_) => {}
        Err(e) if [libc::ENOENT, libc::EOPNOTSUPP, libc::ENOSYS].contains(&e.code) => {}
        Err(e) => return Err(e),
    }
    let begun = client.rpc(
        "upload_begin",
        json!({"path":remote,"size":source_len,"digest":digest}),
    )?;
    let id = begun["id"]
        .as_str()
        .ok_or_else(|| Error::new(libc::EPROTO, "missing upload ID"))?
        .to_owned();
    let result = (|| -> Result<()> {
        let mut bytes = vec![0; MAX_IO];
        let mut offset = 0u64;
        let mut uploaded_hash = Sha256::new();
        loop {
            let n = file.read(&mut bytes).map_err(ioerror)?;
            if n == 0 {
                break;
            }
            uploaded_hash.update(&bytes[..n]);
            offset = client.upload_part(&id, offset, &bytes[..n])?;
        }
        if offset != source_len || format!("{:x}", uploaded_hash.finalize()) != digest {
            return Err(Error::new(libc::ESTALE, "source changed while uploading"));
        }
        client.rpc("upload_commit", json!({"id":id,"expected_digest":digest}))?;
        client.rpc("fsync", json!({"path":remote}))?;
        let parent = remote
            .rsplit_once('/')
            .map(|(p, _)| if p.is_empty() { "/" } else { p })
            .unwrap_or("/");
        client.rpc("fsync", json!({"path":parent}))?;
        output(json!({"path":remote,"bytes":offset,"skipped":false,"durable":true}))
    })();
    if result.is_err() {
        let _ = client.rpc("upload_abort", json!({"id":id}));
    }
    result
}

fn get(client: &Client, remote: &str, local: &str) -> Result<()> {
    let stat = client.stat_idempotent(remote)?;
    if stat.kind != "file" {
        return Err(Error::new(libc::EINVAL, "get source is not regular file"));
    }
    let opened = client.rpc("open", json!({"ino":stat.ino,"flags":libc::O_RDONLY}))?;
    let fh = opened["fh"]
        .as_u64()
        .ok_or_else(|| Error::new(libc::EPROTO, "missing handle"))?;
    let result = (|| -> Result<()> {
        let mut file = File::create(local).map_err(ioerror)?;
        let mut offset = 0;
        while offset < stat.size {
            let size = (stat.size - offset).min(MAX_IO as u64) as usize;
            let bytes = client.read_idempotent(
                json!({"ino":stat.ino,"fh":fh,"offset":offset,"size":size}),
                size,
            )?;
            if bytes.is_empty() {
                return Err(Error::new(libc::EIO, "unexpected EOF"));
            }
            file.write_all(&bytes).map_err(ioerror)?;
            offset += bytes.len() as u64;
        }
        file.sync_all().map_err(ioerror)?;
        output(json!({"path":local,"bytes":offset}))
    })();
    let close = client.rpc("close", json!({"fh":fh}));
    result.and(close.map(|_| ()))
}
/// One `/proc/self/mountinfo` record: the mountpoint (field 5, kernel
/// escaped) and the filesystem type after the `-` separator.
#[derive(Clone, Debug, PartialEq, Eq)]
struct MountInfoEntry {
    mountpoint: std::path::PathBuf,
    fstype: String,
}

/// The kernel escapes space, tab, newline and backslash in mountinfo fields
/// as `\040`, `\011`, `\012` and `\134`.
fn decode_mountinfo_field(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut chars = raw.chars();
    while let Some(ch) = chars.next() {
        if ch != '\\' {
            out.push(ch);
            continue;
        }
        let digits: String = chars.by_ref().take(3).collect();
        if digits.len() == 3 && digits.bytes().all(|byte| byte.is_ascii_digit()) {
            if let Ok(byte) = u8::from_str_radix(&digits, 8) {
                out.push(byte as char);
                continue;
            }
        }
        out.push('\\');
        out.push_str(&digits);
    }
    out
}

fn parse_mountinfo(text: &str) -> Vec<MountInfoEntry> {
    let mut entries = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        let Some(raw_mountpoint) = fields.get(4) else {
            continue;
        };
        let Some(separator) = fields.iter().position(|field| *field == "-") else {
            continue;
        };
        let Some(fstype) = fields.get(separator + 1) else {
            continue;
        };
        entries.push(MountInfoEntry {
            mountpoint: std::path::PathBuf::from(decode_mountinfo_field(raw_mountpoint)),
            fstype: (*fstype).to_owned(),
        });
    }
    entries
}

/// Trailing slashes are not significant when comparing mountpoints.
fn normalized_path(path: &Path) -> std::path::PathBuf {
    let mut text = path.to_string_lossy().into_owned();
    while text.len() > 1 && text.ends_with('/') {
        text.pop();
    }
    std::path::PathBuf::from(text)
}

fn canonical_or_normalized(path: &Path) -> std::path::PathBuf {
    let normalized = normalized_path(path);
    std::fs::canonicalize(&normalized).unwrap_or(normalized)
}

fn paths_equal(a: &Path, b: &Path) -> bool {
    canonical_or_normalized(a) == canonical_or_normalized(b)
}

/// Component-wise containment (`/mnt/a/b` is under `/mnt/a`, not `/mnt/ab`).
fn path_within(path: &Path, mountpoint: &Path) -> bool {
    let path = normalized_path(path);
    let mountpoint = normalized_path(mountpoint);
    path == mountpoint || path.starts_with(&mountpoint)
}

/// Longest mountpoint prefix containing `path` (the canonical mount under
/// which a host path lives).
fn mount_containing<'a>(
    entries: &'a [MountInfoEntry],
    path: &Path,
) -> Option<&'a MountInfoEntry> {
    let path = canonical_or_normalized(path);
    entries
        .iter()
        .filter(|entry| path_within(&path, &canonical_or_normalized(&entry.mountpoint)))
        .max_by_key(|entry| canonical_or_normalized(&entry.mountpoint).as_os_str().len())
}

fn is_dtfs_fstype(fstype: &str) -> bool {
    fstype == "dtfs" || fstype == "fuse.dtfs"
}

/// Deterministic local snapshot-control resolution: an explicit
/// `--admin-socket` wins; else `--mount`; else, for create/clone, the DTFS
/// mount containing the canonicalized PATH; else the only DTFS mount on the
/// node. Anything else is refused with an explicit reason instead of a bare
/// ENOENT (audit B10 item 4).
#[derive(Clone, Debug, PartialEq, Eq)]
enum SnapAdminTarget {
    Socket {
        socket: std::path::PathBuf,
        /// Host mountpoint when derived from --mount/mountinfo; None for an
        /// explicit --admin-socket.
        mountpoint: Option<std::path::PathBuf>,
    },
    /// A kernel (`--driver kernel`, fstype `dtfs`) mount: snapshot control is
    /// the per-mount /proc file, never a Unix socket.
    KernelMount(std::path::PathBuf),
    /// A FUSE DTFS mount whose `--snap-admin` socket does not exist.
    MissingSocket {
        mountpoint: std::path::PathBuf,
        socket: std::path::PathBuf,
    },
    /// Several DTFS mounts and no explicit pointer: refuse instead of
    /// guessing which mount owns a mount-relative path.
    Ambiguous(Vec<std::path::PathBuf>),
    /// No DTFS mount is available to derive a socket from.
    NotFound,
}

impl SnapAdminTarget {
    fn socket(&self) -> Option<&Path> {
        match self {
            SnapAdminTarget::Socket { socket, .. } => Some(socket),
            _ => None,
        }
    }

    fn mountpoint(&self) -> Option<&Path> {
        match self {
            SnapAdminTarget::Socket { mountpoint, .. } => mountpoint.as_deref(),
            SnapAdminTarget::KernelMount(mountpoint)
            | SnapAdminTarget::MissingSocket { mountpoint, .. } => Some(mountpoint),
            _ => None,
        }
    }
}

fn snap_target_for_mount(
    entry: &MountInfoEntry,
    socket_exists: &dyn Fn(&Path) -> bool,
) -> SnapAdminTarget {
    if entry.fstype == "dtfs" {
        return SnapAdminTarget::KernelMount(entry.mountpoint.clone());
    }
    let socket = default_snap_admin_socket(&entry.mountpoint);
    if socket_exists(&socket) {
        SnapAdminTarget::Socket {
            socket,
            mountpoint: Some(entry.mountpoint.clone()),
        }
    } else {
        SnapAdminTarget::MissingSocket {
            mountpoint: entry.mountpoint.clone(),
            socket,
        }
    }
}

/// Pure resolution core (mountinfo text and socket existence injected) so
/// every refusal branch is unit-testable without a real DTFS mount.
fn snap_admin_target_with(
    args: &Args,
    path: Option<&str>,
    mountinfo_text: Option<&str>,
    socket_exists: &dyn Fn(&Path) -> bool,
) -> Result<SnapAdminTarget> {
    if let Some(socket) = args.options.get("admin-socket") {
        if socket.is_empty() {
            return Err(Error::new(libc::EINVAL, "--admin-socket must not be empty"));
        }
        // The explicit pointer is authoritative: it wins over --mount and
        // path discovery (documented, deterministic precedence).
        return Ok(SnapAdminTarget::Socket {
            socket: std::path::PathBuf::from(socket),
            mountpoint: None,
        });
    }
    let entries = mountinfo_text.map(parse_mountinfo).unwrap_or_default();
    if let Some(mount) = args.options.get("mount") {
        if mount.is_empty() {
            return Err(Error::new(libc::EINVAL, "--mount must not be empty"));
        }
        if mountinfo_text.is_none() {
            return Err(Error::new(
                libc::EIO,
                "cannot read /proc/self/mountinfo to resolve --mount",
            ));
        }
        let mount = Path::new(mount);
        let entry = entries
            .iter()
            .find(|entry| paths_equal(&entry.mountpoint, mount))
            .ok_or_else(|| {
                Error::new(
                    libc::EINVAL,
                    format!(
                        "--mount {} is not a live mountpoint (see /proc/self/mountinfo)",
                        mount.display()
                    ),
                )
            })?;
        if !is_dtfs_fstype(&entry.fstype) {
            return Err(Error::new(
                libc::EINVAL,
                format!(
                    "--mount {} is not a DTFS mount (fstype {})",
                    mount.display(),
                    entry.fstype
                ),
            ));
        }
        return Ok(snap_target_for_mount(entry, socket_exists));
    }
    if let Some(path) = path.filter(|path| !path.is_empty()) {
        if let Some(entry) = mount_containing(&entries, Path::new(path)) {
            if is_dtfs_fstype(&entry.fstype) {
                return Ok(snap_target_for_mount(entry, socket_exists));
            }
        }
        // Mount-relative PATHs do not exist on the host. Exactly one DTFS
        // mount is the only possible owner, so resolution stays
        // deterministic without --mount; several candidates refuse.
        let dtfs: Vec<&MountInfoEntry> = entries
            .iter()
            .filter(|entry| is_dtfs_fstype(&entry.fstype))
            .collect();
        return Ok(match dtfs.as_slice() {
            [] => SnapAdminTarget::NotFound,
            [entry] => snap_target_for_mount(entry, socket_exists),
            many => SnapAdminTarget::Ambiguous(
                many.iter().map(|entry| entry.mountpoint.clone()).collect(),
            ),
        });
    }
    Ok(SnapAdminTarget::NotFound)
}

fn snap_admin_target(args: &Args, path: Option<&str>) -> Result<SnapAdminTarget> {
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo").ok();
    snap_admin_target_with(args, path, mountinfo.as_deref(), &|socket| {
        socket.exists()
    })
}

/// Best-effort local socket for read-only verbs that fall back to the server
/// registry when no mount daemon is addressable (A3-2 semantics).
fn snap_admin_socket(args: &Args, path: Option<&str>) -> Option<std::path::PathBuf> {
    snap_admin_target(args, path)
        .ok()
        .and_then(|target| target.socket().map(Path::to_path_buf))
}

/// The kernel driver's per-mount snapshot control file. The module registers
/// `/proc/dtfs-<mount_id>/snapshots` per mount (kernel/dtfs.c); when exactly
/// one such file exists on this node, name it concretely.
fn kernel_snapshot_control_route() -> String {
    let mut routes = Vec::new();
    if let Ok(entries) = std::fs::read_dir("/proc") {
        for entry in entries.flatten() {
            let name = entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Some(id) = name.strip_prefix("dtfs-") else {
                continue;
            };
            if id.is_empty() || !id.bytes().all(|byte| byte.is_ascii_digit()) {
                continue;
            }
            let snapshots = entry.path().join("snapshots");
            if snapshots.exists() {
                routes.push(snapshots);
            }
        }
    }
    routes.sort();
    match routes.as_slice() {
        [route] => route.display().to_string(),
        _ => "/proc/dtfs-<mount_id>/snapshots".to_owned(),
    }
}

/// Read `cache_profile` from a FUSE mount's published contract sidecar when
/// present (`/run/dtfs/contract-<hash16>.json`).
fn fuse_contract_profile_from(path: &Path) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let doc: Value = serde_json::from_str(&raw).ok()?;
    doc.get("cache_profile")
        .and_then(Value::as_str)
        .filter(|profile| !profile.is_empty())
        .map(str::to_owned)
}

fn non_writeback_profile_error(mountpoint: &Path, profile: &str) -> Error {
    Error::new(
        libc::EOPNOTSUPP,
        format!(
            "local snapshots require an isolated-writeback mount (fuse dtfs mount {} uses \
             cache_profile={profile})",
            mountpoint.display(),
        ),
    )
}

/// Explicit refusal for a local snapshot verb that has no usable admin
/// socket: name the reason and the route that does exist.
fn snap_admin_required_error(target: &SnapAdminTarget, usage: &str) -> Error {
    match target {
        SnapAdminTarget::Socket { socket, .. } => Error::new(
            libc::EINVAL,
            format!("internal: socket target {} requires no refusal", socket.display()),
        ),
        SnapAdminTarget::KernelMount(mountpoint) => Error::new(
            libc::EOPNOTSUPP,
            format!(
                "kernel dtfs mount {} has no local snapshot admin socket; kernel snapshot control \
                 is the per-mount /proc control file {} (read it to list snapshots; write one \
                 command per line: create <name> <path>, clone <name> <target>, delete <name>), \
                 or drop --local to use the server-side snapshot",
                mountpoint.display(),
                kernel_snapshot_control_route(),
            ),
        ),
        SnapAdminTarget::MissingSocket { mountpoint, socket } => {
            let contract_path = default_contract_path(mountpoint);
            if let Some(profile) = fuse_contract_profile_from(&contract_path)
                .filter(|profile| profile != "isolated-writeback")
            {
                return non_writeback_profile_error(mountpoint, &profile);
            }
            Error::new(
                libc::ENOENT,
                format!(
                    "fuse dtfs mount {} has no snapshot admin socket at {}; start the mount with \
                     --snap-admin auto (or --snap-admin PATH together with --admin-socket PATH)",
                    mountpoint.display(),
                    socket.display(),
                ),
            )
        }
        SnapAdminTarget::Ambiguous(mountpoints) => Error::new(
            libc::EINVAL,
            format!(
                "{usage} cannot pick a local snapshot admin socket: {} DTFS mounts are present \
                 ({}); pass --mount <host mountpoint> or --admin-socket PATH",
                mountpoints.len(),
                mountpoints
                    .iter()
                    .map(|mountpoint| mountpoint.display().to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            ),
        ),
        SnapAdminTarget::NotFound => Error::new(
            libc::EINVAL,
            format!(
                "{usage} cannot locate a local snapshot admin socket: PATH is mount-relative, so \
                 pass --mount <host mountpoint> (the mount running with --snap-admin auto) or \
                 --admin-socket PATH",
            ),
        ),
    }
}

/// Snapshot control paths are mount-relative; reject the common mistake of
/// passing the host mountpoint path (it would be prefixed onto the server
/// root and resolve to a bogus nested path).
fn reject_host_mount_path(args: &Args, path: &str) -> Result<()> {
    if let Some(mount) = args.options.get("mount") {
        reject_host_mount_prefix(path, Path::new(mount))?;
    }
    Ok(())
}

/// The same mistake discovered from mountinfo when `--mount` was not given:
/// the resolved mountpoint is known from the path/containing mount.
fn reject_resolved_host_mount_path(target: &SnapAdminTarget, path: &str) -> Result<()> {
    if let Some(mountpoint) = target.mountpoint() {
        reject_host_mount_prefix(path, mountpoint)?;
    }
    Ok(())
}

fn reject_host_mount_prefix(path: &str, mountpoint: &Path) -> Result<()> {
    let mount = normalized_path(mountpoint);
    let mount = mount.to_string_lossy();
    let mount = mount.trim_end_matches('/');
    if !mount.is_empty() && (path == mount || path.starts_with(&format!("{mount}/"))) {
        return Err(Error::new(
            libc::EINVAL,
            "snapshot paths are mount-relative (e.g. /work); do not include the host mountpoint",
        ));
    }
    Ok(())
}

/// Read the per-mount contract sidecar the FUSE daemon publishes.
fn load_mount_contract(path: &Path) -> Result<Value> {
    let text = std::fs::read_to_string(path).map_err(|error| {
        Error::new(
            error.raw_os_error().unwrap_or(libc::ENOENT),
            format!(
                "no mount contract at {} ({error}); is this a mounted FUSE dtfs mount from this release?",
                path.display()
            ),
        )
    })?;
    serde_json::from_str(&text).map_err(|_| Error::new(libc::EPROTO, "mount contract is corrupt"))
}

/// Gate-stable projection of the mount contract sidecar: every key is always
/// present with a fixed type (absent optional fields become null/empty and
/// the interface list is sorted and deduplicated), while the required
/// semantic fields are refused with EPROTO when missing so a gate never reads
/// a silently absent key as null.
fn stable_contract_json(sidecar: &Value, contract_path: &Path) -> Result<Value> {
    let text = |key: &str| -> Result<String> {
        sidecar
            .get(key)
            .and_then(Value::as_str)
            .map(str::to_owned)
            .ok_or_else(|| {
                Error::new(
                    libc::EPROTO,
                    format!("mount contract is missing '{key}'"),
                )
            })
    };
    let driver = text("driver")?;
    let fsync = text("fsync")?;
    let cache_profile = text("cache_profile")?;
    let write_ack = text("write_ack")?;
    let exclusive = sidecar
        .get("exclusive")
        .and_then(Value::as_bool)
        .ok_or_else(|| Error::new(libc::EPROTO, "mount contract is missing 'exclusive'"))?;
    let claim = sidecar
        .get("claim")
        .and_then(Value::as_str)
        .map(str::to_owned)
        .unwrap_or_else(|| if exclusive { "exclusive" } else { "shared" }.to_owned());
    let mountpoint = sidecar
        .get("mountpoint")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let root = sidecar
        .get("root")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let server_fsync = match sidecar.get("server_fsync") {
        Some(Value::String(policy)) => Value::String(policy.clone()),
        _ => Value::Null,
    };
    let mut interfaces: Vec<String> = sidecar
        .get("interfaces")
        .and_then(Value::as_array)
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default();
    interfaces.sort();
    interfaces.dedup();
    Ok(json!({
        "driver": driver,
        "mountpoint": mountpoint,
        "root": root,
        "fsync": fsync,
        "cache_profile": cache_profile,
        "claim": claim,
        "exclusive": exclusive,
        "write_ack": write_ack,
        "server_fsync": server_fsync,
        "interfaces": interfaces,
        "contract_path": contract_path.display().to_string(),
    }))
}

/// One request/response line over the daemon admin socket.
fn snap_admin_call(socket: &Path, op: &str, args: Value) -> Result<Value> {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixStream;
    let stream = UnixStream::connect(socket).map_err(|e| {
        Error::new(
            e.raw_os_error().unwrap_or(libc::ENOENT),
            format!("snapshot admin socket {}: {e}", socket.display()),
        )
    })?;
    stream.set_read_timeout(Some(Duration::from_secs(600)))?;
    stream.set_write_timeout(Some(Duration::from_secs(600)))?;
    let mut writer = stream.try_clone()?;
    writeln!(writer, "{}", json!({"op": op, "args": args}))?;
    writer.flush()?;
    let mut line = String::new();
    BufReader::new(stream).read_line(&mut line)?;
    if line.trim().is_empty() {
        // EOF before a reply: the daemon went away mid-request. Classify it
        // as a transport failure (the idempotent read path reconnects); an
        // empty line must never masquerade as a schema error.
        return Err(Error::new(
            libc::ECONNRESET,
            format!(
                "snapshot admin socket {} closed before a reply",
                socket.display()
            ),
        ));
    }
    let reply: Value =
        serde_json::from_str(&line).map_err(|e| Error::new(libc::EINVAL, e.to_string()))?;
    if reply.get("ok").and_then(Value::as_bool) == Some(true) {
        Ok(reply.get("result").cloned().unwrap_or(Value::Null))
    } else {
        Err(Error::new(
            reply.get("code").and_then(Value::as_i64).unwrap_or(libc::EIO as i64) as i32,
            reply
                .get("error")
                .and_then(Value::as_str)
                .unwrap_or("snapshot admin error")
                .to_owned(),
        ))
    }
}

/// Read-only admin-socket ops, safe to resend after a transport failure.
/// Mutations (snap_create/snap_clone/snap_upload/snap_delete) stay one-shot.
fn snap_admin_idempotent(op: &str) -> bool {
    matches!(op, "snap_stat" | "snap_list")
}

/// Idempotent admin-socket read with the same bounded transport retry as the
/// JSON client: a daemon restart or socket reset reconnects and resends.
fn snap_admin_call_idempotent(
    socket: &Path,
    op: &str,
    args: Value,
    budget: Duration,
) -> Result<Value> {
    let started = std::time::Instant::now();
    let mut attempts = 0u32;
    loop {
        attempts += 1;
        match snap_admin_call(socket, op, args.clone()) {
            Ok(reply) => return Ok(reply),
            Err(error) => {
                let transport = dtfs_client::is_transport_retryable(&error);
                let left = budget.saturating_sub(started.elapsed());
                if transport && attempts <= MAX_IDEMPOTENT_RETRIES && !left.is_zero() {
                    std::thread::sleep(
                        Duration::from_millis(if attempts == 1 { 20 } else { 100 }).min(left),
                    );
                    continue;
                }
                if transport && attempts > 1 {
                    return Err(Error::new(
                        error.code,
                        format!(
                            "{op} over the snapshot admin socket after {attempts} attempt(s) \
                             in {} ms: {}",
                            started.elapsed().as_millis(),
                            error.message
                        ),
                    ));
                }
                return Err(error);
            }
        }
    }
}

/// The mount daemon answers this exact ENOENT when its in-memory
/// `LocalSnapshots` map does not hold the name: a READY snapshot captured on
/// another node, or any snapshot after a remount, is absent locally even
/// though the server registry has it. Only that answer falls back; a local
/// hit and every other local outcome (EACCES, EOPNOTSUPP, daemon socket
/// errors) stand as they are.
fn local_snapshot_missing(error: &Error) -> bool {
    error.code == libc::ENOENT && error.message == "local snapshot missing"
}

/// A3-2: prefer the mount daemon's local mirror when a control socket is
/// discoverable, and fall back to the server-side implementation only when
/// the daemon reports the name is not local. Offline semantics stay honest:
/// when the fallback cannot reach the server its retryable
/// EHOSTUNREACH/ETIMEDOUT surfaces instead of a fake ENOENT.
fn snap_local_then_server(
    socket: Option<&Path>,
    op: &str,
    args: Value,
    retry_budget: Duration,
    server: impl FnOnce() -> Result<Value>,
) -> Result<Value> {
    match socket {
        Some(socket) => {
            let local = if snap_admin_idempotent(op) {
                snap_admin_call_idempotent(socket, op, args, retry_budget)
            } else {
                snap_admin_call(socket, op, args)
            };
            match local {
                Err(error) if local_snapshot_missing(&error) => server(),
                other => other,
            }
        }
        None => server(),
    }
}

/// Poll the capturing daemon's local record until READY (A3-33: the PRD puts
/// `--wait-ready` on the local create form too). The timeout returns ETIMEDOUT
/// without changing the snapshot state; FAILED is terminal and surfaces the
/// daemon's reason.
fn wait_local_snapshot_ready(socket: &Path, name: &str, timeout: Duration) -> Result<Value> {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        // The poll is a read: a daemon restart mid-wait reconnects instead of
        // failing the create that already happened.
        let stat = snap_admin_call_idempotent(
            socket,
            "snap_stat",
            json!({"name": name}),
            timeout,
        )?;
        match stat
            .get("state")
            .and_then(Value::as_str)
            .unwrap_or_default()
        {
            "READY" => return Ok(stat),
            "FAILED" => {
                let reason = stat
                    .get("fail_reason")
                    .and_then(Value::as_str)
                    .filter(|reason| !reason.is_empty())
                    .unwrap_or("upload failed");
                return Err(Error::new(
                    libc::EIO,
                    format!("snapshot {name} FAILED: {reason}"),
                ));
            }
            _ => {}
        }
        if std::time::Instant::now() >= deadline {
            return Err(Error::new(
                libc::ETIMEDOUT,
                format!("snapshot {name} is not ready"),
            ));
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

fn main() {
    let result = Args::parse(env::args().skip(1)).and_then(run);
    if let Err(e) = result {
        eprintln!("dtfs: {e}");
        std::process::exit(match e.code {
            libc::EINVAL => 2,
            libc::EACCES | libc::EPERM => 3,
            libc::ESTALE => 4,
            // Transport-classified failures and admission pressure are
            // retryable by the caller; the client already exhausted its own
            // bounded reconnect/resend for idempotent operations.
            libc::EAGAIN
            | libc::ETIMEDOUT
            | libc::EHOSTUNREACH
            | libc::ECONNRESET
            | libc::EPIPE
            | libc::ENOTCONN
            | libc::ENETUNREACH
            | libc::ECONNREFUSED => 5,
            _ => 1,
        });
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine as _;

    #[cfg(target_os = "linux")]
    fn with_range_file(name: &str, check: impl FnOnce(&Path, &File)) {
        let nonce = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_nanos();
        let dir = env::temp_dir().join(format!("dtfs-range-{name}-{}-{nonce}", std::process::id()));
        std::fs::create_dir(&dir).unwrap();
        let path = dir.join("segments");
        let file = File::options().read(true).write(true).create_new(true).open(&path).unwrap();
        check(&path, &file);
        drop(file);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn range_validation_checks_alignment_eof_and_overflow() {
        // fast-covers: crates/cli/src/range.rs#validate
        let p = 4096;
        for insert in [false, true] {
            for (offset, length) in [(1, p), (p, p - 1), (p, 0), (3 * p, p), (4 * p, p)] {
                assert_eq!(
                    range::validate(insert, 3 * p, offset, length).unwrap_err().code,
                    libc::EINVAL
                );
            }
        }
        for len in [2 * p, 3 * p] {
            assert_eq!(range::validate(false, 3 * p, p, len).unwrap_err().code, libc::EINVAL);
        }
        assert_eq!(range::validate(false, 3 * p + 1, p, 2 * p).unwrap(), p + 1);
        assert_eq!(range::validate(true, p + 1, p, 3 * p).unwrap(), 4 * p + 1);
        let max = i64::MAX as u64;
        assert_eq!(range::validate(true, max - p, 0, p).unwrap(), max);
        for size in [max - p + 1, u64::MAX] {
            assert_eq!(range::validate(true, size, 0, p).unwrap_err().code, libc::EFBIG);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn range_command_preserves_hard_links_and_open_handles() {
        // fast-covers: crates/cli/src/main.rs#@file
        // fast-covers: crates/cli/src/main.rs#run
        // fast-covers: crates/cli/src/main.rs#with_range_file
        // fast-covers: crates/cli/src/range.rs#@file
        // fast-covers: crates/cli/src/range.rs#command
        // fast-covers: crates/cli/src/range.rs#is_dtfs_fuse
        // fast-covers: crates/cli/src/range.rs#allocate
        use std::os::unix::fs::{FileExt, MetadataExt};
        assert!(USAGE.contains("dtfs range"));
        with_range_file("links", |path, file| {
            let p = 4096;
            let alias = path.with_file_name("alias");
            let head = vec![b'A'; p];
            let original = [head.clone(), vec![b'B'; 2 * p], vec![b'!']].concat();
            file.write_all_at(&original, 0).unwrap();
            file.sync_all().unwrap();
            std::fs::hard_link(path, &alias).unwrap();
            let stat = file.metadata().unwrap();
            let device = format!("{}:{}", libc::major(stat.dev()), libc::minor(stat.dev()));
            let mounts = std::fs::read_to_string("/proc/self/mountinfo").unwrap();
            let dtfs_fuse = mounts.lines().any(|line| {
                line.split_whitespace().nth(2) == Some(device.as_str())
                    && (line.contains(" - fuse.dtfs ") || line.contains(" - fuse.dtfs-fuse "))
            });
            assert_eq!(range::is_dtfs_fuse(file).unwrap(), dtfs_fuse);
            let args = |op: &str, len: &str| {
                let words = ["range", op, alias.to_str().unwrap(), "4096", len];
                Args::parse(words.into_iter().map(String::from)).unwrap()
            };
            range::command(&args("collapse", "8192")).unwrap();
            assert_eq!(std::fs::read(path).unwrap(), [head.clone(), vec![b'!']].concat());
            run(args("insert", "12288")).unwrap();
            let expected = [head, vec![0; 3 * p], vec![b'!']].concat();
            let mut readback = vec![0; expected.len()];
            file.read_exact_at(&mut readback, 0).unwrap();
            assert_eq!(readback, expected);
            assert_eq!(file.metadata().unwrap().len(), expected.len() as u64);
            for link in [path, alias.as_path()] {
                assert_eq!(std::fs::metadata(link).unwrap().ino(), stat.ino());
                assert_eq!(std::fs::read(link).unwrap(), expected);
            }
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn range_shift_preserves_holes_and_allocated_zero_pages() {
        // fast-covers: crates/cli/src/range.rs#shift
        // fast-covers: crates/cli/src/range.rs#extents
        // fast-covers: crates/cli/src/range.rs#rewrite
        use std::os::fd::AsRawFd;
        use std::os::unix::fs::FileExt;
        with_range_file("sparse", |path, file| {
            let p = 4096u64;
            file.write_all_at(&[b'A'; 4096], 0).unwrap();
            file.write_all_at(&[0; 4096], p).unwrap();
            file.write_all_at(b"!", 3 * p).unwrap();
            file.sync_all().unwrap();
            let original = std::fs::read(path).unwrap();
            let seek = |offset: u64, whence| {
                // SAFETY: file owns the live descriptor for the entire call.
                unsafe { libc::lseek(file.as_raw_fd(), offset as _, whence) }
            };
            assert_eq!(seek(p, libc::SEEK_HOLE), (2 * p) as i64);
            let size = 3 * p + 1;
            range::shift(file, true, p, p, size, size + p).unwrap();
            assert_eq!(seek(p, libc::SEEK_DATA), (2 * p) as i64);
            assert_eq!(seek(2 * p, libc::SEEK_HOLE), (3 * p) as i64);
            assert_eq!(seek(3 * p, libc::SEEK_DATA), (4 * p) as i64);
            let mut expected = vec![b'A'; 4096];
            expected.extend_from_slice(&[0; 3 * 4096]);
            expected.push(b'!');
            assert_eq!(std::fs::read(path).unwrap(), expected);
            range::shift(file, false, p, p, size + p, size).unwrap();
            assert_eq!(std::fs::read(path).unwrap(), original);
            assert_eq!(seek(p, libc::SEEK_DATA), p as i64);
            assert_eq!(seek(p, libc::SEEK_HOLE), (2 * p) as i64);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn range_shift_bounds_affected_tail_before_mutation() {
        // fast-covers: crates/cli/src/range.rs#shift
        use std::os::unix::fs::FileExt;
        with_range_file("limit", |path, file| {
            let p = 4096u64;
            let max = 16u64 << 20;
            let size = p + max;
            file.write_all_at(b"start", 0).unwrap();
            file.write_all_at(b"!", size - 1).unwrap();
            file.sync_all().unwrap();
            for (insert, offset, target) in [(true, p, size + p), (false, 0, size - p)] {
                let error = range::shift(file, insert, offset, p, size, target).unwrap_err();
                assert_eq!(error.code, libc::EOPNOTSUPP);
                assert_eq!(file.metadata().unwrap().len(), size);
            }
            let error = range::shift(file, false, p, p, size - 1, size - p - 1).unwrap_err();
            assert_eq!(error.code, libc::EAGAIN);
            // The limit applies to the affected tail, not to total file size.
            range::shift(file, false, p, max - p, size, 2 * p).unwrap();
            let mut expected = vec![0; 8192];
            expected[..5].copy_from_slice(b"start");
            expected[8191] = b'!';
            assert_eq!(std::fs::read(path).unwrap(), expected);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn range_rejected_extension_does_not_rewrite_the_tail() {
        // fast-covers: crates/cli/src/range.rs#shift
        use std::os::unix::fs::FileExt;
        with_range_file("readonly", |path, file| {
            let data = vec![b'X'; 4097];
            file.write_all_at(&data, 0).unwrap();
            file.sync_all().unwrap();
            let read = File::open(path).unwrap();
            let expected = read.set_len(8193).unwrap_err().raw_os_error().unwrap();
            let err = range::shift(&read, true, 4096, 4096, 4097, 8193).unwrap_err();
            assert_eq!(err.code, expected);
            assert_eq!(std::fs::read(path).unwrap(), data);
        });
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn range_invalid_commands_leave_bytes_unchanged() {
        // fast-covers: crates/cli/src/main.rs#run
        // fast-covers: crates/cli/src/range.rs#command
        use std::os::unix::fs::FileExt;
        with_range_file("invalid", |path, file| {
            let original = vec![b'A'; 8192];
            file.write_all_at(&original, 0).unwrap();
            let name = path.to_str().unwrap();
            for words in [
                vec!["range"],
                vec!["range", "unknown", name, "0", "4096"],
                vec!["range", "insert", name, "-1", "4096"],
                vec!["range", "insert", name, "0", "abc"],
                vec!["range", "collapse", name, "4096", "4096"],
                vec!["range", "insert", name, "8192", "4096"],
                vec!["range", "collapse", name, "1", "4096"],
                vec!["range", "collapse", name, "0", "4096", "--read-only=true"],
            ] {
                let args = Args::parse(words.iter().map(|w| w.to_string())).unwrap();
                assert_eq!(run(args).unwrap_err().code, libc::EINVAL, "{words:?}");
                assert_eq!(std::fs::read(path).unwrap(), original);
            }
        });
    }

    #[test]
    fn v030_login_token_local_mount_and_auth_args_parse_and_propagate() {
        // 1. `dtfs login` with bare `--readonly` switch + `--ttl` + `--token-out` + `--oidc-issuer`.
        let login = Args::parse(
            [
                "login",
                "--endpoint",
                "http://127.0.0.1:9840",
                "--prefix",
                "/datasets",
                "--readonly",
                "--ttl",
                "14d",
                "--token-out",
                "/tmp/pat.tok",
                "--oidc-issuer",
                "https://auth.example.test/oidc",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(login.word(0).unwrap(), "login");
        assert_eq!(login.opt("prefix", "/"), "/datasets");
        assert!(bool_option(&login, "readonly").unwrap());
        assert_eq!(login.opt("ttl", ""), "14d");
        assert_eq!(login.opt("token-out", ""), "/tmp/pat.tok");
        assert_eq!(login.opt("oidc-issuer", ""), "https://auth.example.test/oidc");

        // 2. `dtfs token create/list/revoke`, `dtfs logout`, `dtfs whoami`.
        let tok_create = Args::parse(
            [
                "token",
                "create",
                "--prefix",
                "/ml",
                "--readonly",
                "--ttl",
                "7d",
                "--name",
                "ci-reader",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(tok_create.word(0).unwrap(), "token");
        assert_eq!(tok_create.word(1).unwrap(), "create");
        assert!(bool_option(&tok_create, "readonly").unwrap());
        assert_eq!(tok_create.opt("name", ""), "ci-reader");

        let tok_revoke = Args::parse(
            ["token", "revoke", "tok_abc123"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(tok_revoke.word(2).unwrap(), "tok_abc123");

        // 3. `dtfs local-mount <MOUNTPOINT>` normalizes to `mount` + `--local-server=true`
        //    and populates all FuseV2Config + clientd_config hard-limit / QoS / local-server fields!
        let lm_raw = Args::parse(
            [
                "local-mount",
                "/tmp/dtfs-local-mnt",
                "--local-server-lib",
                "/opt/dtfs/libdtfs_local_server.so",
                "--allow-unverified-local-lib",
                "--cache-dir",
                "/tmp/dtfs-local-cache",
                "--bos-config",
                "/etc/dtfs/bos.json",
                "--local-backend",
                "/var/lib/dtfs/local-store",
                "--local-admin-socket",
                "/run/dtfs/local.sock",
                "--statfs-usage",
                "mount_root",
                "--max-rss-bytes",
                "1073741824",
                "--max-dirty-bytes",
                "536870912",
                "--max-spill-bytes",
                "268435456",
                "--max-cached-inodes",
                "32768",
                "--max-open-files",
                "4096",
                "--max-read-iops",
                "20000",
                "--max-write-iops",
                "10000",
                "--max-meta-iops",
                "50000",
                "--max-read-bps",
                "500000000",
                "--max-write-bps",
                "250000000",
                "--quota-bytes",
                "10737418240",
                "--quota-files",
                "100000",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let lm = normalize_cli_command(lm_raw).unwrap();
        assert_eq!(lm.word(0).unwrap(), "mount");
        assert_eq!(lm.word(1).unwrap(), "/tmp/dtfs-local-mnt");
        assert!(bool_option(&lm, "local-server").unwrap());

        #[cfg(feature = "fuse")]
        {
            assert!(matches!(
                parse_fuse_engine_hint(&lm).unwrap(),
                FuseEngineHint::ExplicitV2(dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded)
            ));
            let cfg = build_fuse_v2_config(
                &lm,
                "http://127.0.0.1:9840",
                dtfs_client::DEFAULT_RPC_ENDPOINT,
                String::new(),
                Path::new("/tmp/dtfs-local-mnt"),
                dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded,
                false,
                false,
                30,
            )
            .unwrap();
            assert_eq!(
                cfg.local_server_lib.as_deref(),
                Some(Path::new("/opt/dtfs/libdtfs_local_server.so"))
            );
            assert!(cfg.allow_unverified_local_lib);
            assert_eq!(cfg.statfs_usage, dtfs_fuse::v2::fs::StatfsUsageMode::MountRoot);
            assert_eq!(cfg.max_rss_bytes, 1_073_741_824);
            assert_eq!(cfg.clientd_config.max_rss_bytes, 1_073_741_824);
            assert_eq!(cfg.clientd_config.max_dirty_bytes_total, 536_870_912);
            assert_eq!(cfg.clientd_config.max_spill_bytes, 268_435_456);
            assert_eq!(cfg.max_inodes, 32_768);
            assert_eq!(cfg.max_pinned_inodes, 32_768);
            assert_eq!(cfg.hard_max_pinned_inodes, 65_536);
            assert_eq!(cfg.max_open_handles, 4_096);
            assert_eq!(cfg.max_read_iops, 20_000);
            assert_eq!(cfg.max_write_iops, 10_000);
            assert_eq!(cfg.max_meta_iops, 50_000);
            assert_eq!(cfg.max_read_bps, 500_000_000);
            assert_eq!(cfg.max_write_bps, 250_000_000);
            assert_eq!(cfg.clientd_config.max_read_iops, 20_000);
            assert_eq!(cfg.clientd_config.max_write_iops, 10_000);
            assert_eq!(cfg.clientd_config.max_meta_iops, 50_000);
            assert_eq!(cfg.clientd_config.max_read_bytes_per_sec, 500_000_000);
            assert_eq!(cfg.clientd_config.max_write_bytes_per_sec, 250_000_000);
            assert_eq!(cfg.quota_bytes, 10_737_418_240);
            assert_eq!(cfg.quota_files, 100_000);
            assert_eq!(
                cfg.clientd_config.local_backend.as_deref(),
                Some("/var/lib/dtfs/local-store")
            );
            let local_json: Value =
                serde_json::from_str(cfg.local_server_config_json.as_deref().unwrap()).unwrap();
            assert_eq!(local_json["bos_config"], "/etc/dtfs/bos.json");
            assert_eq!(local_json["local_backend"], "/var/lib/dtfs/local-store");
            assert_eq!(local_json["admin_socket"], "/run/dtfs/local.sock");
            assert_eq!(local_json["quota_bytes"], 10_737_418_240u64);
            assert_eq!(local_json["quota_files"], 100_000u64);
        }

        // 4. `dtfs mount --auth device` parses cleanly and rejects unknown `--auth` values.
        let mount_dev = Args::parse(
            ["mount", "/tmp/mnt", "--auth", "device"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(mount_dev.opt("auth", ""), "device");
        let bad_auth = Args::parse(
            ["mount", "/tmp/mnt", "--auth", "bogus"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(run(bad_auth).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn du_df_options_parse_and_gate_on_their_own_flags() {
        // K-13/K-14 CLI surface: du/df accept their own options without a
        // mount context, and unknown options still fail closed.
        let du = Args::parse(
            [
                "du",
                "/work/tree",
                "--refresh",
                "true",
                "--wait-ms",
                "1500",
                "--kernel-server",
                "127.0.0.1:7901",
                "--token-file",
                "/tmp/token",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(du.word(0).unwrap(), "du");
        assert_eq!(du.number("wait-ms", 0).unwrap(), 1500);
        assert_eq!(du.opt("refresh", "false"), "true");
        assert_eq!(du.opt("kernel-server", ""), "127.0.0.1:7901");
        let df = Args::parse(
            ["df", "/work", "--store", "true"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(df.word(0).unwrap(), "df");
        assert_eq!(df.opt("store", "false"), "true");
        assert!(Args::parse(
            ["du", "/work", "--not-an-option", "1"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err());
    }
    #[test]
    fn snapshot_paths_reject_host_mountpoint() {
        let host = Args::parse(
            [
                "snapshot",
                "create",
                "/mnt/dtfs/work",
                "s1",
                "--local",
                "true",
                "--mount",
                "/mnt/dtfs",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let error = reject_host_mount_path(&host, "/mnt/dtfs/work").unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("mount-relative"));
        let inside = Args::parse(
            [
                "snapshot",
                "create",
                "/work",
                "s1",
                "--local",
                "true",
                "--mount",
                "/mnt/dtfs",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert!(reject_host_mount_path(&inside, "/work").is_ok());
    }
    #[test]
    fn tree_hash_aggregate_is_order_independent_and_content_sensitive() {
        let mut a = vec![
            "file\0/a\0100644\03\0aaa".to_owned(),
            "file\0/b\0100644\02\0bbb".to_owned(),
        ];
        let mut b = a.iter().rev().cloned().collect::<Vec<_>>();
        assert_eq!(tree_hash_aggregate(&mut a), tree_hash_aggregate(&mut b));
        let baseline = tree_hash_aggregate(&mut a);
        let mut changed = vec![
            "file\0/a\0100644\03\0aac".to_owned(),
            "file\0/b\0100644\02\0bbb".to_owned(),
        ];
        assert_ne!(tree_hash_aggregate(&mut changed), baseline);
    }
    #[test]
    fn options_anywhere() {
        let a = Args::parse(
            [
                "--endpoint",
                "http://test",
                "mount",
                "/mnt",
                "--read-bps",
                "0",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(a.word(0).unwrap(), "mount");
        assert_eq!(a.number("read-bps", 99).unwrap(), 0);
    }
    #[test]
    fn explicit_native_transport_and_server_alias_are_parsed_without_a_token_value() {
        let args = Args::parse(
            [
                "mount",
                "/mnt/dtfs",
                "--driver",
                "kernel",
                "--server",
                "http://192.0.2.8:9840",
                "--kernel-server",
                "192.0.2.8:9841",
                "--token-file",
                "/run/secrets/dtfs-token",
                "--rpc-slots",
                "8",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(args.opt("endpoint", ""), "http://192.0.2.8:9840");
        assert_eq!(args.opt("kernel-server", ""), "192.0.2.8:9841");
        assert_eq!(args.opt("driver", ""), "kernel");
        assert!(Args::parse(
            ["--endpoint", "http://a", "--server", "http://b"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err());
        assert!(Args::parse(
            ["--token", "synthetic-credential-must-never-be-an-option"]
                .into_iter()
                .map(str::to_owned)
        )
        .is_err());
    }
    #[test]
    fn cache_disk_options_reach_the_client_config() {
        let args = Args::parse(
            [
                "mount",
                "/mnt",
                "--cache-disk",
                "/var/lib/dtfs/cache-client",
                "--cache-disk-percent",
                "25",
                "--cache-disk-verify",
                "false",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let parsed = LocalDiskCacheConfig::from_options(&args.options)
            .unwrap()
            .expect("--cache-disk enables the tier");
        assert_eq!(
            parsed.path,
            std::path::PathBuf::from("/var/lib/dtfs/cache-client")
        );
        assert_eq!(parsed.max_percent, 25);
        assert!(!parsed.verify_reads);
        assert!(
            Args::parse(
                ["mount", "/mnt", "--cache-disk", "relative/path"]
                    .into_iter()
                    .map(str::to_owned)
            )
            .is_ok(),
            "parse accepts the option; validation happens in from_options"
        );
        let bad = Args::parse(
            ["mount", "/mnt", "--cache-disk", "relative/path"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert!(LocalDiskCacheConfig::from_options(&bad.options).is_err());
    }
    #[test]
    fn rejects_unknown_duplicate_missing() {
        for a in [
            vec!["--unknown", "x"],
            vec!["--root", "/", "--root", "/x"],
            vec!["--root"],
        ] {
            assert!(Args::parse(a.into_iter().map(str::to_owned)).is_err());
        }
    }
    #[test]
    fn shared_page_pack_option_requires_the_exact_fuse_transport_before_io() {
        for words in [
            vec![
                "unmount",
                "/not-a-test-mount",
                "--peer-page-pack-coalescing=true",
            ],
            vec![
                "mount",
                "/not-a-test-mount",
                "--peer-page-pack-coalescing=true",
            ],
            vec![
                "mount",
                "/not-a-test-mount",
                "--data-transport",
                "peer-page-write-rw-batch-http",
                "--peer-page-pack-coalescing=yes",
            ],
        ] {
            let args = Args::parse(words.into_iter().map(str::to_owned)).unwrap();
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL);
            assert!(error.message.contains("--peer-page-pack-coalescing"));
        }
    }
    #[test]
    fn isolated_cache_requires_an_explicit_workspace_and_bounded_ttl() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        assert!(matches!(
            fuse_cache_profile(&parse(&[])),
            Ok(dtfs_fuse::CacheProfile::Compat)
        ));
        for args in [
            vec!["--cache-profile=isolated-cache"],
            vec!["--cache-profile=isolated-cache", "--root=/build/.."],
            vec![
                "--cache-profile=isolated-cache",
                "--root=/build",
                "--metadata-ttl-ms=2001",
            ],
            // Compat accepts the flag (a uniform mount call set must not
            // special-case compat) but still validates its range.
            vec!["--metadata-ttl-ms=2001"],
            vec!["--metadata-ttl-ms=0"],
        ] {
            assert!(fuse_cache_profile(&parse(&args)).is_err());
        }
        // Compat + metadata-ttl-ms is accepted and stays compat.
        assert!(matches!(
            fuse_cache_profile(&parse(&["--cache-profile=compat", "--metadata-ttl-ms=1000"])),
            Ok(dtfs_fuse::CacheProfile::Compat)
        ));
        assert!(matches!(
            fuse_cache_profile(&parse(&["--metadata-ttl-ms=1000"])),
            Ok(dtfs_fuse::CacheProfile::Compat)
        ));
        assert!(matches!(
            fuse_cache_profile(&parse(&["--cache-profile=isolated-cache", "--root=/build"])),
            Ok(dtfs_fuse::CacheProfile::IsolatedCache { metadata_ttl }) if metadata_ttl == Duration::from_secs(1)
        ));
    }

    #[test]
    fn writeback_background_rejects_non_fuse_commands_before_io() {
        for words in [
            vec!["stat", "/"],
            vec!["unmount", "/mnt/dtfs"],
            vec!["mount", "/mnt/dtfs", "--driver=kernel"],
        ] {
            let args = Args::parse(
                words
                    .into_iter()
                    .chain(["--writeback-max-background=16"])
                    .map(str::to_owned),
            )
            .unwrap();
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL);
            assert_eq!(
                error.message,
                "--writeback-max-background applies only to FUSE mounts"
            );
        }
    }

    #[test]
    fn kernel_root_ino_defaults_to_the_server_root_without_http() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        let mut resolved = false;
        assert_eq!(
            kernel_root_ino(&parse(&[]), |_| {
                resolved = true;
                Ok(99)
            })
            .unwrap(),
            1
        );
        assert_eq!(
            kernel_root_ino(&parse(&["--root-ino=42"]), |_| {
                resolved = true;
                Ok(99)
            })
            .unwrap(),
            42
        );
        // A3-12: the inode space is 64-bit end to end (kernel kstrtou64,
        // server registry, DTFS_INO_LEASE_BASE = 1 << 40 for client-created
        // inodes); only 0 is invalid.
        assert_eq!(
            kernel_root_ino(&parse(&["--root-ino=4294967296"]), |_| Ok(1)).unwrap(),
            u64::from(u32::MAX) + 1
        );
        assert_eq!(
            kernel_root_ino(&parse(&["--root-ino=1099511627777"]), |_| Ok(1)).unwrap(),
            (1 << 40) + 1
        );
        assert_eq!(
            kernel_root_ino(&parse(&["--root-ino=18446744073709551615"]), |_| Ok(1)).unwrap(),
            u64::MAX
        );
        assert!(!resolved, "default and --root-ino must not resolve --root");
        // An explicit --root still resolves through the endpoint (CSI path).
        assert_eq!(
            kernel_root_ino(&parse(&["--root=/build/ws"]), |path| {
                assert_eq!(path, "/build/ws");
                Ok(7)
            })
            .unwrap(),
            7
        );
        for args in [
            vec!["--root-ino=0"],
            // Values beyond u64 cannot be mount data at all.
            vec!["--root-ino=18446744073709551616"],
            vec!["--root-ino=1", "--root=/"],
        ] {
            assert_eq!(
                kernel_root_ino(&parse(&args), |_| Ok(1)).unwrap_err().code,
                libc::EINVAL
            );
        }
    }

    #[test]
    fn writeback_background_requires_a_batch_workspace_and_bounded_decimal() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        assert_eq!(
            fuse_writeback_background(&parse(&[]), false, 16).unwrap(),
            None
        );
        for profile in ["--cache-profile=compat", "--cache-profile=isolated-cache"] {
            let args = parse(&[profile, "--root=/build", "--writeback-max-background=16"]);
            assert_eq!(
                fuse_writeback_background(&args, true, 16).unwrap_err().code,
                libc::EINVAL
            );
        }
        let args = parse(&[
            "--cache-profile=isolated-writeback",
            "--root=/build",
            "--writeback-max-background",
            "64",
        ]);
        assert_eq!(
            fuse_writeback_background(&args, true, 64).unwrap(),
            Some(64)
        );
        assert_eq!(
            fuse_writeback_background(&args, true, 63).unwrap_err().code,
            libc::EINVAL
        );
        assert_eq!(
            fuse_writeback_background(&args, false, 64)
                .unwrap_err()
                .code,
            libc::EINVAL
        );
        for value in ["0", "65", "+16", "-1", "65536", "", "1.0"] {
            let option = format!("--writeback-max-background={value}");
            let args = parse(&[
                "--cache-profile=isolated-writeback",
                "--root=/build",
                &option,
            ]);
            assert_eq!(
                fuse_writeback_background(&args, true, 64).unwrap_err().code,
                libc::EINVAL
            );
        }
        let args = parse(&[
            "--cache-profile=isolated-writeback",
            "--root=/build",
            "--writeback-max-background=1",
        ]);
        assert_eq!(fuse_writeback_background(&args, true, 1).unwrap(), Some(1));
    }

    #[test]
    fn gds_ext4_dir_only_accepts_readonly_kernel_mounts() {
        let parse = |words: &[&str]| Args::parse(words.iter().copied().map(str::to_owned)).unwrap();
        let plain = parse(&["mount", "/mnt", "--driver=kernel"]);
        assert_eq!(kernel_gds_ext4_dir(&plain).unwrap(), None);
        let words = [
            "mount",
            "/mnt",
            "--driver=kernel",
            "--gds-ext4-dir",
            "/cache",
        ];
        let args = parse(&words);
        assert_eq!(
            kernel_gds_ext4_dir(&args).unwrap(),
            Some(Path::new("/cache"))
        );
        for flag in [
            "--read-only=false",
            "--report-fstype=xfs",
            "--report-fstype=btrfs",
        ] {
            let mut invalid = words.to_vec();
            invalid.push(flag);
            assert_eq!(run(parse(&invalid)).unwrap_err().code, libc::EINVAL);
        }
        for invalid in [
            vec!["mount", "/mnt", "--driver=fuse", "--gds-ext4-dir=/cache"],
            vec!["stat", "/", "--gds-ext4-dir=/cache"],
            vec![
                "mount",
                "/mnt",
                "--driver=kernel",
                "--gds-ext4-dir=relative",
            ],
            vec![
                "mount",
                "/mnt",
                "--driver=kernel",
                "--gds-ext4-dir=/cache/.",
            ],
        ] {
            assert!(run(parse(&invalid))
                .unwrap_err()
                .message
                .contains("--gds-ext4-dir"));
        }
    }

    #[test]
    fn kernel_claim_options_are_mount_and_kernel_only() {
        // Any non-mount command rejects the kernel claim/tuning options early.
        for option in [
            "--exclusive=true",
            "--sock-buf-bytes=1048576",
            "--dirty-age-ms=500",
            "--clean-page-target-bytes=4096",
            "--meta-batch=false",
        ] {
            let args =
                Args::parse(["stat", "/"].into_iter().chain([option]).map(str::to_owned)).unwrap();
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL);
            assert!(
                error.message.contains("kernel mount options"),
                "{option}: {}",
                error.message
            );
        }
        // FUSE mounts still refuse the kernel tuning options; --exclusive is
        // now shared and validated by fuse_claim_mount below.
        for option in [
            "--sock-buf-bytes=1048576",
            "--dirty-age-ms=500",
            "--clean-page-target-bytes=4096",
            "--meta-batch=false",
        ] {
            let args = Args::parse(
                ["mount", "/not-a-test-mount", option]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL);
            assert!(error.message.contains("kernel-only"), "{}", error.message);
        }
    }

    #[test]
    fn meta_batch_option_defaults_on_and_only_takes_booleans() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        let none = parse(&["mount", "/mnt/dtfs"]);
        assert!(meta_batch_option(&none).unwrap());
        for (value, expected) in [("true", true), ("false", false)] {
            let option = format!("--meta-batch={value}");
            let args = parse(&["mount", "/mnt/dtfs", &option]);
            assert_eq!(meta_batch_option(&args).unwrap(), expected, "{value}");
        }
        for value in ["on", "off", "1", "yes"] {
            let option = format!("--meta-batch={value}");
            let args = parse(&["mount", "/mnt/dtfs", &option]);
            let error = meta_batch_option(&args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL, "{value}");
            assert!(error.message.contains("must be true or false"), "{value}");
        }
    }

    #[test]
    fn cache_percent_bounds_are_enforced_before_io() {
        for value in ["0", "91", "abc", "-1"] {
            let option = format!("--cache-percent={value}");
            let args = Args::parse(
                ["stat", "/", option.as_str()]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(run(args).unwrap_err().code, libc::EINVAL, "{value}");
        }
    }

    #[test]
    fn writeback_flush_window_applies_only_to_writeback_mounts_and_is_bounded() {
        let args = Args::parse(
            ["mount", "/not-a-test-mount", "--writeback-flush-ms=4"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("isolated-writeback"),
            "{}",
            error.message
        );
        for value in ["0", "101", "abc", "-1"] {
            let option = format!("--writeback-flush-ms={value}");
            let args = Args::parse(
                [
                    "mount",
                    "/not-a-test-mount",
                    "--cache-profile=isolated-writeback",
                    "--root=/build",
                    option.as_str(),
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(run(args).unwrap_err().code, libc::EINVAL, "{value}");
        }
    }

    #[test]
    fn writeback_queue_bytes_applies_only_to_writeback_fuse_mounts_and_is_numeric() {
        // Outside a FUSE mount the flag is refused instead of silently ignored.
        let args = Args::parse(
            ["stat", "/", "--writeback-queue-bytes=67108864"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("only to FUSE mounts"),
            "{}",
            error.message
        );
        // A FUSE mount without the isolated-writeback profile has no queue to
        // cap; the same rule as --writeback-flush-ms.
        let args = Args::parse(
            ["mount", "/not-a-test-mount", "--writeback-queue-bytes=67108864"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("isolated-writeback"),
            "{}",
            error.message
        );
        // Non-numeric values fail before any mount work; numeric values are
        // clamped to [1 MiB, 256 MiB] (proven in the fuse-crate geometry test)
        // instead of being refused.
        for value in ["abc", "-1", "18446744073709551616"] {
            let option = format!("--writeback-queue-bytes={value}");
            let args = Args::parse(
                [
                    "mount",
                    "/not-a-test-mount",
                    "--cache-profile=isolated-writeback",
                    "--root=/build",
                    option.as_str(),
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .unwrap();
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL, "{value}");
        }
    }

    #[test]
    fn fuse_rejects_the_json_data_transport() {
        let words = ["mount", "/not-a-test-mount", "--data-transport=json"];
        let args = Args::parse(words.into_iter().map(str::to_owned)).unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("protobuf gRPC") && error.message.contains("raw binary"),
            "{}",
            error.message
        );
        // Raw binary values remain valid for FUSE; only JSON is forbidden.
        for transport in ["raw-http", "raw-batch-http", "raw-rw-batch-http"] {
            let option = format!("--data-transport={transport}");
            let args = Args::parse(
                ["mount", "/not-a-test-mount", option.as_str()]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            // The value is accepted by parsing; the mount itself is not run.
            assert_eq!(args.opt("data-transport", ""), transport);
        }
    }

    #[test]
    fn rpc_endpoint_and_concurrency_apply_only_to_fuse_mounts() {
        for words in [vec!["stat", "/"], vec!["ls", "/"]] {
            for option in [
                "--rpc-endpoint=127.0.0.1:1",
                "--rpc-concurrency=8",
                "--rpc-connections=2",
            ] {
                let args =
                    Args::parse(words.iter().copied().chain([option]).map(str::to_owned)).unwrap();
                let error = run(args).unwrap_err();
                assert_eq!(error.code, libc::EINVAL, "{option}");
                assert!(error.message.contains("FUSE mounts"), "{}", error.message);
            }
        }
        for value in ["0", "1025", "abc", "-1"] {
            let option = format!("--rpc-concurrency={value}");
            let args = Args::parse(
                ["mount", "/not-a-test-mount", option.as_str()]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(run(args).unwrap_err().code, libc::EINVAL, "{value}");
        }
        for value in ["0", "65", "abc", "-1"] {
            let option = format!("--rpc-connections={value}");
            let args = Args::parse(
                ["mount", "/not-a-test-mount", option.as_str()]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            assert_eq!(run(args).unwrap_err().code, libc::EINVAL, "{value}");
        }
        let args = Args::parse(
            ["mount", "/not-a-test-mount", "--rpc-endpoint="]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(run(args).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn fuse_exclusive_requires_writeback_and_generates_a_mount_identity() {
        let writeback = dtfs_fuse::CacheProfile::IsolatedWriteback {
            metadata_ttl: Duration::from_millis(100),
        };
        assert!(fuse_claim_mount(writeback, false).unwrap().is_none());
        for profile in [
            dtfs_fuse::CacheProfile::Compat,
            dtfs_fuse::CacheProfile::IsolatedCache {
                metadata_ttl: Duration::from_millis(100),
            },
        ] {
            assert_eq!(
                fuse_claim_mount(profile, true).unwrap_err().code,
                libc::EINVAL
            );
        }
        let id = fuse_claim_mount(writeback, true).unwrap().unwrap();
        assert_ne!(id, 0);
        // The generator never emits the reserved zero identity.
        for _ in 0..16 {
            assert_ne!(mount_claim_id(), 0);
        }
        // FUSE --exclusive without the writeback profile fails before any
        // mount syscall or RPC.
        let args = Args::parse(
            ["mount", "/not-a-test-mount", "--exclusive=true"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("isolated-writeback"),
            "{}",
            error.message
        );
        let args = Args::parse(
            ["mount", "/not-a-test-mount", "--exclusive=maybe"]
                .into_iter()
                .map(str::to_owned),
        )
        .unwrap();
        assert_eq!(run(args).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn kernel_cache_disk_options_translate_the_frozen_subset() {
        let args = Args::parse(
            [
                "mount",
                "/mnt/dtfs",
                "--driver",
                "kernel",
                "--cache-disk",
                "/var/lib/dtfs-cache",
                "--cache-disk-bytes",
                "8589934592",
                "--cache-disk-percent",
                "30",
                "--cache-disk-verify",
                "false",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let parsed = kernel_cache_disk_options(&args).unwrap();
        assert_eq!(parsed.path.as_deref(), Some("/var/lib/dtfs-cache"));
        assert_eq!(parsed.bytes, Some(8_589_934_592));
        assert_eq!(parsed.percent, Some(30));
        assert_eq!(parsed.verify, Some(false));

        // Capacity-only overrides ride on the node-level path.
        let args = Args::parse(
            [
                "mount",
                "/mnt/dtfs",
                "--driver",
                "kernel",
                "--cache-disk-percent",
                "10",
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let parsed = kernel_cache_disk_options(&args).unwrap();
        assert_eq!(parsed.path, None);
        assert_eq!(parsed.percent, Some(10));

        for (option, value) in [
            ("cache-disk-percent", "0"),
            ("cache-disk-percent", "91"),
            ("cache-disk-verify", "1"),
            ("cache-disk", "relative/path"),
            ("cache-disk", "/var/lib/dtfs-cache/"),
        ] {
            let args = Args::parse(
                ["mount", "/mnt/dtfs", "--driver", "kernel", &format!("--{option}"), value]
                    .into_iter()
                    .map(str::to_owned),
            )
            .unwrap();
            assert!(
                kernel_cache_disk_options(&args).is_err(),
                "accepted --{option} {value}"
            );
        }
    }

    #[test]
    fn kernel_dirty_disk_requires_explicit_exclusive_writable_cache() {
        let parse = |flags: &[&str]| {
            let args = Args::parse(
                ["mount", "/mnt", "--driver=kernel", "--cache-disk-dirty-bytes=4096"]
                    .into_iter()
                    .chain(flags.iter().copied())
                    .map(str::to_owned),
            )
            .unwrap();
            kernel_cache_disk_options(&args)
        };
        let path = "--cache-disk=/var/lib/dtfs-cache";
        let exclusive = "--exclusive=true";
        assert_eq!(parse(&[path, exclusive]).unwrap().dirty_bytes, Some(4096));
        for flags in [
            vec![exclusive],
            vec![path],
            vec![path, "--exclusive=false"],
            vec![path, exclusive, "--read-only=true"],
            vec![path, exclusive, "--gds-ext4-dir=/var/lib/snapshot"],
        ] {
            assert_eq!(parse(&flags).unwrap_err().code, libc::EINVAL, "{flags:?}");
        }
    }

    #[test]
    fn kernel_dirty_disk_limits_match_native_parser() {
        let parse = |value: &str| {
            let args = Args::parse(
                [
                    "mount", "/mnt", "--driver=kernel", "--cache-disk=/nvme/cache",
                    "--exclusive=true", "--cache-disk-dirty-bytes", value,
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .unwrap();
            kernel_cache_disk_options(&args)
        };
        for bytes in [0, 4096, 4097, 1u64 << 40] {
            assert_eq!(parse(&bytes.to_string()).unwrap().dirty_bytes, Some(bytes));
        }
        for value in ["4095", "1099511627777", "+4096", "4096 ", "-1", "4KiB",
                      "18446744073709551616", "000000000000000004096"] {
            assert_eq!(parse(value).unwrap_err().code, libc::EINVAL, "{value}");
        }
    }

    #[test]
    fn kernel_mount_rejects_node_level_and_fuse_only_cache_disk_flags() {
        // These flags are not mount options in the frozen kernel contract:
        // they must fail through the kernel branch's FUSE-only list instead
        // of being silently dropped (the mount never reaches the kernel).
        let token_path = std::env::temp_dir().join(format!(
            "dtfs-kernel-cache-disk-token-{}",
            std::process::id()
        ));
        std::fs::write(&token_path, "synthetic").unwrap();
        for flag in [
            "--cache-disk-block-bytes",
            "--cache-disk-min-free-bytes",
            "--cache-disk-meta-bytes",
        ] {
            let args = Args::parse(
                [
                    "mount",
                    "/mnt/dtfs",
                    "--driver",
                    "kernel",
                    "--token-file",
                    token_path.to_str().unwrap(),
                    flag,
                    "1048576",
                ]
                .into_iter()
                .map(str::to_owned),
            )
            .unwrap();
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL, "{flag}");
            assert_eq!(error.message, "FUSE-only mount option", "{flag}");
        }
        let _ = std::fs::remove_file(&token_path);
    }

    /// One-shot fake mount daemon: accepts a single admin connection, reads
    /// the request line and writes `reply` back.
    fn one_shot_admin_socket(tag: &str, reply: Value) -> std::path::PathBuf {
        use std::io::{BufRead, BufReader, Write as _};
        use std::os::unix::net::UnixListener;
        use std::sync::atomic::{AtomicU64, Ordering};
        static SERIAL: AtomicU64 = AtomicU64::new(0);
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cli-{tag}-{}-{}",
            std::process::id(),
            SERIAL.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("snap.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        std::thread::spawn(move || {
            if let Ok((stream, _)) = listener.accept() {
                let mut line = String::new();
                let mut writer = stream.try_clone().unwrap();
                let _ = BufReader::new(stream).read_line(&mut line);
                let _ = writeln!(writer, "{reply}");
                let _ = writer.flush();
            }
            let _ = std::fs::remove_dir_all(&dir);
        });
        socket
    }

    #[test]
    fn local_snapshot_missing_is_only_the_daemons_own_enoent() {
        assert!(local_snapshot_missing(&Error::new(
            libc::ENOENT,
            "local snapshot missing"
        )));
        assert!(!local_snapshot_missing(&Error::new(
            libc::ENOENT,
            "no such file or directory"
        )));
        assert!(!local_snapshot_missing(&Error::new(
            libc::EACCES,
            "local snapshot missing"
        )));
        assert!(!local_snapshot_missing(&Error::new(
            libc::EOPNOTSUPP,
            "local snapshots require an isolated-writeback mount"
        )));
    }

    #[test]
    fn snap_admin_local_missing_falls_back_to_the_server() {
        // A3-2: node B stats a READY snapshot captured on node A. The daemon
        // holds no local record and answers ENOENT "local snapshot missing";
        // the CLI must retry through the server registry.
        let socket = one_shot_admin_socket(
            "snap-fallback",
            json!({"ok":false,"code":libc::ENOENT,"error":"local snapshot missing"}),
        );
        let mut server_calls = 0;
        let value = snap_local_then_server(
            Some(&socket),
            "snap_stat",
            json!({"name":"s1"}),
            Duration::from_secs(1),
            || {
                server_calls += 1;
                Ok(json!({"name":"s1","state":"READY"}))
            },
        )
        .unwrap();
        assert_eq!(server_calls, 1);
        assert_eq!(value["state"], "READY");
    }

    #[test]
    fn snap_admin_local_hit_never_consults_the_server() {
        let socket = one_shot_admin_socket(
            "snap-hit",
            json!({"ok":true,"result":{"name":"s1","state":"LOCAL_ONLY"}}),
        );
        let mut server_calls = 0;
        let value = snap_local_then_server(
            Some(&socket),
            "snap_stat",
            json!({"name":"s1"}),
            Duration::from_secs(1),
            || {
                server_calls += 1;
                Ok(json!({"name":"s1","state":"READY"}))
            },
        )
        .unwrap();
        assert_eq!(server_calls, 0);
        assert_eq!(value["state"], "LOCAL_ONLY");
    }

    #[test]
    fn snap_admin_other_local_errors_do_not_fall_back() {
        // A local authority/refusal answer is final: the server path must
        // not mask it (and a local-only mount stays usable offline).
        let socket = one_shot_admin_socket(
            "snap-denied",
            json!({"ok":false,"code":libc::EACCES,"error":"denied"}),
        );
        let mut server_calls = 0;
        let error = snap_local_then_server(
            Some(&socket),
            "snap_delete",
            json!({"name":"s1"}),
            Duration::from_secs(1),
            || {
                server_calls += 1;
                Ok(json!({}))
            },
        )
        .unwrap_err();
        assert_eq!(error.code, libc::EACCES);
        assert_eq!(server_calls, 0);
    }

    #[test]
    fn snap_without_a_socket_uses_the_server_path() {
        let mut server_calls = 0;
        let value = snap_local_then_server(
            None,
            "snap_stat",
            json!({"name":"s1"}),
            Duration::from_secs(1),
            || {
                server_calls += 1;
                Ok(json!({"name":"s1","state":"READY"}))
            },
        )
        .unwrap();
        assert_eq!(server_calls, 1);
        assert_eq!(value["name"], "s1");
    }

    #[test]
    fn snap_admin_idempotent_read_reconnects_after_a_closed_socket() {
        // A daemon restart mid-request closes the socket before the reply;
        // the idempotent read must reconnect and resend instead of failing.
        use std::io::{BufRead, BufReader, Write};
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!("dtfs-snap-retry-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("admin.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        let worker = std::thread::spawn(move || {
            let (first, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(first.try_clone().unwrap()).read_line(&mut line);
            drop(first);
            let (mut second, _) = listener.accept().unwrap();
            let mut line = String::new();
            let _ = BufReader::new(second.try_clone().unwrap()).read_line(&mut line);
            let _ = writeln!(
                second,
                "{}",
                json!({"ok": true, "result": {"name": "s1", "state": "READY"}})
            );
            let _ = second.flush();
        });
        let value = snap_admin_call_idempotent(
            &socket,
            "snap_stat",
            json!({"name": "s1"}),
            Duration::from_secs(2),
        )
        .unwrap();
        assert_eq!(value["state"], "READY");
        worker.join().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Test-side snapshot admin daemon: one Unix socket, one JSON line per
    /// connection, replies from `handler(poll_index, request)`. The worker
    /// stops when the returned flag is raised, so tests can join it after the
    /// CLI call under test returns.
    fn admin_fixture(
        handler: impl Fn(usize, &Value) -> Value + Send + 'static,
    ) -> (
        std::path::PathBuf,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<Vec<Value>>,
    ) {
        use std::os::unix::net::UnixListener;
        let dir = std::env::temp_dir().join(format!(
            "dtfs-admin-fixture-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("admin.sock");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || {
            use std::io::{BufRead, BufReader, Write};
            let mut requests = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !worker_stop.load(std::sync::atomic::Ordering::Acquire)
                && std::time::Instant::now() < deadline
            {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut line = String::new();
                        if BufReader::new(stream.try_clone().unwrap())
                            .read_line(&mut line)
                            .is_err()
                        {
                            continue;
                        }
                        let Ok(request) = serde_json::from_str::<Value>(&line) else {
                            continue;
                        };
                        let reply = handler(requests.len(), &request);
                        requests.push(request);
                        let _ = writeln!(stream, "{reply}");
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
            let _ = std::fs::remove_dir_all(&dir);
            requests
        });
        (socket, stop, worker)
    }

    // A3-9: `snapshot upload NAME` documents action as optional and defaults
    // to start; the CLI must validate the value and pass `start` through. The
    // daemon-side start arm landed with the FUSE batch (A3-36), so the CLI
    // half is the parse contract plus the exact request on the wire.
    #[test]
    fn snapshot_upload_action_parses_the_documented_forms() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        assert_eq!(snap_upload_action(&parse(&[])).unwrap(), "start");
        for action in ["start", "pause", "resume", "retry"] {
            assert_eq!(
                snap_upload_action(&parse(&["--action", action])).unwrap(),
                action
            );
        }
        // Unknown verbs (including case and legacy flag spellings) are
        // refused with EINVAL and the usage line, never forwarded.
        for verb in ["stop", "Start", "PAUSE", "", "start;rm"] {
            let error = snap_upload_action(&parse(&["--action", verb])).unwrap_err();
            assert_eq!(error.code, libc::EINVAL, "--action {verb:?}");
            assert!(error.message.contains("--action"), "{verb:?}");
            assert!(
                error.message.contains("usage: dtfs snapshot upload"),
                "{verb:?}: {}",
                error.message
            );
        }
    }

    // Strict per-verb option surface: an option a snapshot verb does not
    // consume is refused before any socket/RPC work instead of being silently
    // ignored.
    #[test]
    fn snapshot_options_are_scoped_to_their_verbs() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        for (words, option) in [
            (vec!["snapshot", "list", "s1", "--action", "start"], "action"),
            (vec!["snapshot", "stat", "s1", "--all", "true"], "all"),
            (vec!["snapshot", "upload", "s1", "--local", "true"], "local"),
            (vec!["snapshot", "delete", "s1", "--wait-ready", "true"], "wait-ready"),
        ] {
            let full = words;
            let error = run(parse(&full)).unwrap_err();
            assert_eq!(error.code, libc::EINVAL, "{option}");
            assert!(
                error.message.contains(&format!("--{option}")),
                "{option}: {}",
                error.message
            );
            assert!(error.message.contains("see --help"), "{option}");
        }
        // --no-upload is a local-capture option: the server-side create must
        // not silently accept (and ignore) it.
        let error = run(parse(&[
            "snapshot",
            "create",
            "/app",
            "s1",
            "--no-upload",
            "true",
        ]))
        .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("--no-upload"), "{}", error.message);
        assert!(error.message.contains("--local"), "{}", error.message);
        // Unknown snapshot verbs fail with the verb list.
        let error = run(parse(&["snapshot", "restore", "s1"])).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("create/list/stat/clone/upload/delete"));
        // --json only belongs to contract.
        for words in [
            vec!["stat", "/", "--json", "true"],
            vec!["snapshot", "list", "--json", "true"],
        ] {
            let error = run(parse(&words)).unwrap_err();
            assert_eq!(error.code, libc::EINVAL);
            assert!(error.message.contains("--json applies only to contract"));
        }
        // --snap-admin is a mount option, not a control pointer.
        let error = run(parse(&["snapshot", "list", "--snap-admin", "auto"])).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("--snap-admin applies only to mount"));
    }

    #[test]
    fn snapshot_upload_defaults_to_start_on_the_admin_socket() {
        let (socket, stop, worker) = admin_fixture(|_, _| {
            json!({"ok": true, "result": {"name": "s1", "state": "LOCAL_ONLY"}})
        });
        let args = Args::parse(
            [
                "snapshot",
                "upload",
                "s1",
                "--admin-socket",
                socket.to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        run(args).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        let requests = worker.join().unwrap();
        assert_eq!(requests.len(), 1);
        assert_eq!(requests[0]["op"], "snap_upload");
        assert_eq!(requests[0]["args"]["name"], "s1");
        assert_eq!(requests[0]["args"]["action"], "start");
        // An unknown action fails before any socket traffic.
        let (socket, stop, worker) = admin_fixture(|_, _| {
            panic!("unknown action must not reach the daemon");
        });
        let args = Args::parse(
            [
                "snapshot",
                "upload",
                "s1",
                "--action",
                "strt",
                "--admin-socket",
                socket.to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert!(worker.join().unwrap().is_empty());
    }

    // A3-10: `--local` is a validated boolean like its neighbouring flags;
    // any other spelling must fail EINVAL instead of silently taking the
    // server-side variant (a different consistency class).
    #[test]
    fn snapshot_local_flag_is_a_validated_boolean() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        for value in ["1", "yes", "TRUE", "on", ""] {
            let args = parse(&["snapshot", "create", "/app", "s1", "--local", value]);
            let error = run(args).unwrap_err();
            assert_eq!(error.code, libc::EINVAL, "--local {value}");
            assert!(error.message.contains("--local"), "--local {value}");
        }
        // The documented spelling really takes the local (daemon) path. With
        // no discoverable admin socket the refusal is explicit and names both
        // pointers (B10 item 4: this used to be a bare ENOENT), never a
        // silent server-side snapshot RPC.
        let args = parse(&["snapshot", "create", "/app", "s1", "--local", "true"]);
        let target = snap_admin_target_with(&args, Some("/app"), Some(""), &|_| false).unwrap();
        assert_eq!(target, SnapAdminTarget::NotFound);
        let error = snap_admin_required_error(&target, "snapshot create PATH NAME --local true");
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("--mount"), "{}", error.message);
        assert!(error.message.contains("--admin-socket"), "{}", error.message);
        // An explicit --mount that is not a live mountpoint is refused with
        // the mountpoint named, not a socket ENOENT.
        let missing = format!("/dtfs-test-missing-mount-{}", std::process::id());
        let args = parse(&[
            "snapshot",
            "create",
            "/app",
            "s1",
            "--local",
            "true",
            "--mount",
            &missing,
        ]);
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(
            error.message.contains("not a live mountpoint"),
            "{}",
            error.message
        );
        assert!(error.message.contains(&missing), "{}", error.message);
    }

    #[test]
    fn mountinfo_parser_decodes_escapes_and_finds_the_containing_mount() {
        let text = "\
36 24 0:32 / / rw,relatime - overlay overlay rw\n\
77 24 0:45 / /dtfs-test-fuse rw,nosuid - fuse.dtfs dtfs rw,user_id=0\n\
88 24 0:46 / /dtfs-test-kernel rw - dtfs dtfs rw,addr=127.0.0.1\n\
99 24 0:47 / /dtfs-test\\040space rw - fuse.dtfs dtfs rw\n";
        let entries = parse_mountinfo(text);
        assert_eq!(entries.len(), 4);
        assert_eq!(
            entries[1],
            MountInfoEntry {
                mountpoint: std::path::PathBuf::from("/dtfs-test-fuse"),
                fstype: "fuse.dtfs".into(),
            }
        );
        assert_eq!(
            entries[3].mountpoint,
            std::path::PathBuf::from("/dtfs-test space")
        );
        // Longest (deepest) containing mountpoint wins; sibling prefixes do
        // not count.
        assert_eq!(
            mount_containing(&entries, Path::new("/dtfs-test-fuse/work/a"))
                .map(|entry| entry.fstype.as_str()),
            Some("fuse.dtfs")
        );
        // A sibling with the mountpoint as a string prefix but not as a
        // path component falls back to the root mount.
        assert_eq!(
            mount_containing(&entries, Path::new("/dtfs-test-fusex"))
                .map(|entry| entry.fstype.as_str()),
            Some("overlay")
        );
        assert_eq!(
            mount_containing(&entries, Path::new("/dtfs-test space/x"))
                .map(|entry| entry.mountpoint.display().to_string()),
            Some("/dtfs-test space".to_owned())
        );
        assert_eq!(
            mount_containing(&entries, Path::new("/elsewhere"))
                .map(|entry| entry.fstype.as_str()),
            Some("overlay")
        );
    }

    /// The resolution core fed a synthetic mount table: explicit pointers are
    /// deterministic, path containment and the single-mount fallback resolve
    /// the owning mount, and every unusable state names its reason.
    #[test]
    fn snap_admin_resolution_is_deterministic() {
        let table = "\
36 24 0:32 / / rw - overlay overlay rw\n\
77 24 0:45 / /dtfs-test-fuse rw - fuse.dtfs dtfs rw\n\
88 24 0:46 / /dtfs-test-kernel rw - dtfs dtfs rw,addr=127.0.0.1\n";
        // The synthetic fuse mount's derived socket is the one default name.
        let fuse_socket = dtfs_fuse::default_snap_admin_socket(Path::new("/dtfs-test-fuse"));
        let kernel_socket = dtfs_fuse::default_snap_admin_socket(Path::new("/dtfs-test-kernel"));
        let exists = |socket: &Path| socket == fuse_socket;
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();

        // Explicit --admin-socket wins even against --mount.
        let args = parse(&[
            "snapshot",
            "create",
            "/app",
            "s1",
            "--admin-socket",
            "/tmp/explicit.sock",
            "--mount",
            "/dtfs-test-kernel",
        ]);
        assert_eq!(
            snap_admin_target_with(&args, Some("/app"), Some(table), &exists).unwrap(),
            SnapAdminTarget::Socket {
                socket: std::path::PathBuf::from("/tmp/explicit.sock"),
                mountpoint: None,
            }
        );

        // --mount on a fuse.dtfs mount derives the canonical socket, and on
        // a kernel dtfs mount is a KernelMount (no UDS to derive).
        let args = parse(&["snapshot", "create", "/app", "s1", "--mount", "/dtfs-test-fuse"]);
        assert_eq!(
            snap_admin_target_with(&args, Some("/app"), Some(table), &exists).unwrap(),
            SnapAdminTarget::Socket {
                socket: fuse_socket.clone(),
                mountpoint: Some(std::path::PathBuf::from("/dtfs-test-fuse")),
            }
        );
        let args = parse(&["snapshot", "create", "/app", "s1", "--mount", "/dtfs-test-kernel"]);
        assert_eq!(
            snap_admin_target_with(&args, Some("/app"), Some(table), &exists).unwrap(),
            SnapAdminTarget::KernelMount(std::path::PathBuf::from("/dtfs-test-kernel"))
        );

        // Without pointers, a host PATH under a DTFS mount resolves through
        // containment; the same is true when the socket is missing, but then
        // the target says so explicitly.
        let args = parse(&["snapshot", "create", "/dtfs-test-fuse/work", "s1", "--local", "true"]);
        assert_eq!(
            snap_admin_target_with(&args, Some("/dtfs-test-fuse/work"), Some(table), &exists)
                .unwrap(),
            SnapAdminTarget::Socket {
                socket: fuse_socket.clone(),
                mountpoint: Some(std::path::PathBuf::from("/dtfs-test-fuse")),
            }
        );
        let missing = |_socket: &Path| false;
        assert_eq!(
            snap_admin_target_with(&args, Some("/dtfs-test-fuse/work"), Some(table), &missing)
                .unwrap(),
            SnapAdminTarget::MissingSocket {
                mountpoint: std::path::PathBuf::from("/dtfs-test-fuse"),
                socket: fuse_socket.clone(),
            }
        );
        let args = parse(&["snapshot", "create", "/dtfs-test-kernel/a", "s1", "--local", "true"]);
        assert_eq!(
            snap_admin_target_with(&args, Some("/dtfs-test-kernel/a"), Some(table), &exists)
                .unwrap(),
            SnapAdminTarget::KernelMount(std::path::PathBuf::from("/dtfs-test-kernel"))
        );

        // A mount-relative PATH is not on the host; with several DTFS mounts
        // the CLI refuses to guess instead of picking one.
        let args = parse(&["snapshot", "create", "/work", "s1", "--local", "true"]);
        match snap_admin_target_with(&args, Some("/work"), Some(table), &exists).unwrap() {
            SnapAdminTarget::Ambiguous(mountpoints) => {
                assert_eq!(mountpoints.len(), 2);
            }
            other => panic!("expected Ambiguous, got {other:?}"),
        }
        // With exactly one DTFS mount it is the only possible owner.
        let single = "36 24 0:32 / / rw - overlay overlay rw\n\
88 24 0:46 / /dtfs-test-kernel rw - dtfs dtfs rw\n";
        assert_eq!(
            snap_admin_target_with(&args, Some("/work"), Some(single), &exists).unwrap(),
            SnapAdminTarget::KernelMount(std::path::PathBuf::from("/dtfs-test-kernel"))
        );
        // No DTFS mounts at all: explicit NotFound (never a bare socket
        // ENOENT from a derived path).
        let none = "36 24 0:32 / / rw - overlay overlay rw\n";
        assert_eq!(
            snap_admin_target_with(&args, Some("/work"), Some(none), &exists).unwrap(),
            SnapAdminTarget::NotFound
        );

        // --mount must name a live mountpoint and it must be DTFS.
        let args = parse(&["snapshot", "create", "/app", "s1", "--mount", "/not-mounted"]);
        let error = snap_admin_target_with(&args, Some("/app"), Some(table), &exists).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("not a live mountpoint"));
        let args = parse(&["snapshot", "create", "/app", "s1", "--mount", "/"]);
        let error = snap_admin_target_with(&args, Some("/app"), Some(table), &exists).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("not a DTFS mount"), "{}", error.message);
        // An unreadable mount table cannot validate --mount.
        let args = parse(&["snapshot", "create", "/app", "s1", "--mount", "/dtfs-test-fuse"]);
        let error = snap_admin_target_with(&args, Some("/app"), None, &exists).unwrap_err();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("/proc/self/mountinfo"));

        // The kernel refusal names the /proc control route and its commands.
        let refusal = snap_admin_required_error(
            &SnapAdminTarget::KernelMount(std::path::PathBuf::from("/dtfs-test-kernel")),
            "snapshot create PATH NAME --local true",
        );
        assert_eq!(refusal.code, libc::EOPNOTSUPP);
        assert!(refusal.message.contains("/proc/dtfs"), "{}", refusal.message);
        assert!(refusal.message.contains("snapshots"), "{}", refusal.message);
        assert!(
            refusal.message.contains("create <name> <path>"),
            "{}",
            refusal.message
        );
        assert!(
            refusal.message.contains("clone <name> <target>"),
            "{}",
            refusal.message
        );
        assert!(refusal.message.contains("/dtfs-test-kernel"));
        // The missing-socket refusal names the derived path and the mount
        // option that publishes it.
        let refusal = snap_admin_required_error(
            &SnapAdminTarget::MissingSocket {
                mountpoint: std::path::PathBuf::from("/dtfs-test-fuse"),
                socket: fuse_socket.clone(),
            },
            "snapshot create PATH NAME --local true",
        );
        assert_eq!(refusal.code, libc::ENOENT);
        assert!(refusal.message.contains("--snap-admin auto"));
        assert!(refusal.message.contains(&fuse_socket.display().to_string()));
        // Ambiguity lists every candidate and asks for --mount.
        let refusal = snap_admin_required_error(
            &SnapAdminTarget::Ambiguous(vec![
                std::path::PathBuf::from("/dtfs-test-fuse"),
                std::path::PathBuf::from("/dtfs-test-kernel"),
            ]),
            "snapshot upload NAME",
        );
        assert_eq!(refusal.code, libc::EINVAL);
        assert!(refusal.message.contains("/dtfs-test-fuse, /dtfs-test-kernel"));
        assert!(refusal.message.contains("--mount"));
        let refusal = snap_admin_required_error(&SnapAdminTarget::NotFound, "snapshot upload NAME");
        assert_eq!(refusal.code, libc::EINVAL);
        assert!(refusal.message.contains("--mount"));
        assert!(refusal.message.contains("--admin-socket"));
        assert!(refusal.message.contains("snapshot upload NAME"));
    }

    #[test]
    fn kernel_snapshot_control_route_is_discovered_or_generic() {
        let route = kernel_snapshot_control_route();
        // Either the concrete per-mount control file or the documented
        // pattern; both name the kernel route B10/B05 gates use.
        assert!(
            route.starts_with("/proc/dtfs-") && route.ends_with("/snapshots"),
            "{route}"
        );
    }

    #[test]
    fn host_mountpoint_paths_are_refused_from_the_resolved_mount_too() {
        let resolved = SnapAdminTarget::Socket {
            socket: std::path::PathBuf::from("/run/dtfs/snap-x.sock"),
            mountpoint: Some(std::path::PathBuf::from("/dtfs-test-fuse")),
        };
        let error =
            reject_resolved_host_mount_path(&resolved, "/dtfs-test-fuse/work").unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("mount-relative"));
        assert!(reject_resolved_host_mount_path(&resolved, "/work").is_ok());
        assert!(reject_resolved_host_mount_path(&SnapAdminTarget::NotFound, "/work").is_ok());
        // Root mountpoints never trigger the prefix check.
        let root_socket = SnapAdminTarget::Socket {
            socket: std::path::PathBuf::from("/run/dtfs/snap-x.sock"),
            mountpoint: Some(std::path::PathBuf::from("/")),
        };
        assert!(reject_resolved_host_mount_path(&root_socket, "/work").is_ok());
    }

    // The `--json` switch of `contract`: bare form (never eats a positional
    // PATH) and the explicit true|false form both parse.
    #[test]
    fn contract_json_switch_parses_bare_and_boolean_forms() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        let args = parse(&["contract", "--mount", "/dtfs-test-mnt", "--json"]);
        assert_eq!(args.opt("json", "false"), "true");
        assert_eq!(args.opt("mount", ""), "/dtfs-test-mnt");
        assert_eq!(args.words, vec!["contract".to_owned()]);
        // A bare --json in front of another option leaves it untouched.
        let args = parse(&["contract", "--json", "--mount", "/dtfs-test-mnt"]);
        assert_eq!(args.opt("json", "false"), "true");
        assert_eq!(args.opt("mount", ""), "/dtfs-test-mnt");
        assert_eq!(args.words, vec!["contract".to_owned()]);
        // A following true/false value binds to the switch.
        let args = parse(&["contract", "--json", "false", "--mount", "/dtfs-test-mnt"]);
        assert_eq!(args.opt("json", "false"), "false");
        assert_eq!(args.words, vec!["contract".to_owned()]);
        let args = parse(&["contract", "--mount=/dtfs-test-mnt", "--json=true"]);
        assert_eq!(args.opt("json", "false"), "true");
        // Any other following token is bound as the value, so a typo fails
        // the boolean validation instead of being ignored.
        let args = parse(&["contract", "--mount", "/dtfs-test-mnt", "--json", "maybe"]);
        assert_eq!(args.opt("json", "false"), "maybe");
        assert_eq!(args.words, vec!["contract".to_owned()]);
    }

    #[test]
    fn contract_json_projection_has_stable_keys_and_values() {
        let sidecar = json!({
            "driver": "fuse",
            "mountpoint": "/mnt/dtfs",
            "root": "/work",
            "fsync": "durable",
            "cache_profile": "isolated-writeback",
            "claim": "exclusive",
            "exclusive": true,
            "write_ack": "client-page-cache",
            "server_fsync": "durable",
            "interfaces": ["peer_read_plans", "raw_http_io", "peer_read_plans"],
        });
        let path = Path::new("/run/dtfs/contract-0123456789abcdef.json");
        let doc = stable_contract_json(&sidecar, path).unwrap();
        let keys: std::collections::BTreeSet<&str> = doc
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(
            keys,
            [
                "driver",
                "mountpoint",
                "root",
                "fsync",
                "cache_profile",
                "claim",
                "exclusive",
                "write_ack",
                "server_fsync",
                "interfaces",
                "contract_path",
            ]
            .into_iter()
            .collect()
        );
        assert_eq!(doc["driver"], "fuse");
        assert_eq!(doc["mountpoint"], "/mnt/dtfs");
        assert_eq!(doc["root"], "/work");
        assert_eq!(doc["fsync"], "durable");
        assert_eq!(doc["cache_profile"], "isolated-writeback");
        assert_eq!(doc["claim"], "exclusive");
        assert_eq!(doc["exclusive"], true);
        assert_eq!(doc["write_ack"], "client-page-cache");
        assert_eq!(doc["server_fsync"], "durable");
        assert_eq!(
            doc["interfaces"],
            json!(["peer_read_plans", "raw_http_io"])
        );
        assert_eq!(
            doc["contract_path"],
            "/run/dtfs/contract-0123456789abcdef.json"
        );

        // Optional fields become stable null/empty values; claim is derived
        // from exclusive when an older sidecar lacks it.
        let sparse = json!({
            "driver": "fuse",
            "fsync": "durable",
            "cache_profile": "compat",
            "write_ack": "server-receipt",
            "exclusive": false,
        });
        let doc = stable_contract_json(&sparse, path).unwrap();
        assert!(doc["mountpoint"].is_null());
        assert!(doc["root"].is_null());
        assert!(doc["server_fsync"].is_null());
        assert_eq!(doc["claim"], "shared");
        assert_eq!(doc["interfaces"], json!([]));

        // Required semantic keys are refused with EPROTO, never silently
        // null.
        for key in ["driver", "fsync", "cache_profile", "write_ack", "exclusive"] {
            let mut broken = sidecar.clone();
            broken.as_object_mut().unwrap().remove(key);
            let error = stable_contract_json(&broken, path).unwrap_err();
            assert_eq!(error.code, libc::EPROTO, "{key}");
            assert!(error.message.contains(key), "{key}: {}", error.message);
        }
        // A wrong type is just as loud as a missing key.
        let mut wrong = sidecar.clone();
        wrong["fsync"] = json!(1);
        assert_eq!(
            stable_contract_json(&wrong, path).unwrap_err().code,
            libc::EPROTO
        );
    }

    #[test]
    fn contract_verb_validates_flags_and_reads_the_sidecar() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|word| (*word).to_owned())).unwrap();
        // --mount (or the positional) is required.
        let error = run(parse(&["contract"])).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("contract needs --mount PATH"));
        // An invalid --json value fails before any sidecar read; the value
        // is validated in the contract arm, not by the global parser.
        let error = run(parse(&[
            "contract",
            "--mount",
            "/dtfs-test-contract-missing",
            "--json",
            "maybe",
        ]))
        .unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("--json"), "{}", error.message);
        // A missing sidecar names the derived path and stays ENOENT.
        let mount = format!("/dtfs-test-contract-missing-{}", std::process::id());
        let error = run(parse(&["contract", "--mount", &mount, "--json", "true"])).unwrap_err();
        assert_eq!(error.code, libc::ENOENT);
        assert!(
            error.message.contains("/run/dtfs/contract-"),
            "{}",
            error.message
        );
        assert!(
            error.message.contains("mounted FUSE dtfs mount"),
            "{}",
            error.message
        );

        // load_mount_contract round-trips a valid sidecar and classifies a
        // corrupt one as EPROTO.
        let dir = std::env::temp_dir().join(format!(
            "dtfs-contract-load-{}-{:?}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("contract.json");
        std::fs::write(&file, r#"{"driver":"fuse","fsync":"durable"}"#).unwrap();
        let doc = load_mount_contract(&file).unwrap();
        assert_eq!(doc["driver"], "fuse");
        std::fs::write(&file, "not json").unwrap();
        let error = load_mount_contract(&file).unwrap_err();
        assert_eq!(error.code, libc::EPROTO);
        assert!(error.message.contains("corrupt"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// Minimal JSON RPC authority for tree-hash: serves one request per
    /// connection and records every request body.
    fn rpc_fixture(
        handler: impl Fn(usize, &Value) -> Value + Send + 'static,
    ) -> (
        String,
        std::sync::Arc<std::sync::atomic::AtomicBool>,
        std::thread::JoinHandle<Vec<Value>>,
    ) {
        use std::io::{BufRead, BufReader, Read, Write};
        use std::net::TcpListener;
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let endpoint = format!("http://{}", listener.local_addr().unwrap());
        listener.set_nonblocking(true).unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let worker_stop = stop.clone();
        let worker = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let deadline = std::time::Instant::now() + Duration::from_secs(10);
            while !worker_stop.load(std::sync::atomic::Ordering::Acquire)
                && std::time::Instant::now() < deadline
            {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let mut reader = BufReader::new(stream.try_clone().unwrap());
                        let mut content_length = 0usize;
                        loop {
                            let mut line = String::new();
                            if reader.read_line(&mut line).is_err() {
                                break;
                            }
                            if line == "\r\n" || line.is_empty() {
                                break;
                            }
                            if let Some(value) =
                                line.to_ascii_lowercase().strip_prefix("content-length:")
                            {
                                content_length = value.trim().parse().unwrap_or(0);
                            }
                        }
                        let mut body = vec![0u8; content_length];
                        if reader.read_exact(&mut body).is_err() {
                            continue;
                        }
                        let Ok(request) = serde_json::from_slice::<Value>(&body) else {
                            continue;
                        };
                        let response = handler(requests.len(), &request);
                        requests.push(request);
                        let body = response.to_string();
                        let _ = write!(
                            stream,
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => break,
                }
            }
            requests
        });
        (endpoint, stop, worker)
    }

    // A3-11: the worker must advance by the bytes actually returned. A short
    // reply (concurrent truncate) previously skipped the unread remainder and
    // emitted an aggregate over fewer bytes than the size recorded per line.
    #[test]
    fn tree_hash_advances_by_the_bytes_actually_read() {
        let payload: Vec<u8> = (0..3000u32).map(|index| (index % 251) as u8).collect();
        let served = payload.clone();
        let (endpoint, stop, worker) = rpc_fixture(move |_, request| {
            match request["op"].as_str().unwrap_or_default() {
                "stat" => json!({"ok": true, "result": {
                    "ino": 42, "kind": "file", "size": served.len(),
                    "mode": 420, "uid": 0, "gid": 0, "nlink": 1,
                    "atime_ns": 1, "mtime_ns": 2, "ctime_ns": 3,
                }}),
                "read" => {
                    let offset = request["args"]["offset"].as_u64().unwrap() as usize;
                    let requested = request["args"]["size"].as_u64().unwrap() as usize;
                    // The walk recorded 3000 bytes; by the first read the file
                    // has shrunk to 1000, so that reply is short.
                    let n = if offset == 0 {
                        requested.min(1000)
                    } else {
                        requested
                    };
                    let end = (offset + n).min(served.len());
                    let data = if offset >= served.len() {
                        &[][..]
                    } else {
                        &served[offset..end]
                    };
                    json!({"ok": true, "result": {
                        "data": base64::engine::general_purpose::STANDARD.encode(data),
                    }})
                }
                other => panic!("unexpected op {other}"),
            }
        });
        let client = Client::new(Config {
            endpoints: vec![endpoint],
            ..Config::default()
        })
        .unwrap();
        let result = tree_hash(&client, "/f", 2).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        let requests = worker.join().unwrap();
        let offsets: Vec<u64> = requests
            .iter()
            .filter(|request| request["op"] == "read")
            .map(|request| request["args"]["offset"].as_u64().unwrap())
            .collect();
        // The second read resumes at byte 1000, not at the requested step.
        assert_eq!(offsets, vec![0, 1000]);
        assert_eq!(result["bytes"].as_u64(), Some(payload.len() as u64));
        let digest = hex::encode(Sha256::digest(&payload));
        let mut expected = vec![format!(
            "file\0/f\0{:o}\0{}\0{digest}",
            420u32,
            payload.len()
        )];
        assert_eq!(
            result["aggregate_sha256"].as_str().unwrap(),
            tree_hash_aggregate(&mut expected)
        );
    }

    // A3-11: an empty reply before the recorded size is a real EOF; the
    // worker must fail instead of advancing zero bytes or hashing short.
    #[test]
    fn tree_hash_rejects_an_empty_read_before_the_recorded_size() {
        let (endpoint, stop, worker) = rpc_fixture(|_, request| {
            match request["op"].as_str().unwrap_or_default() {
                "stat" => json!({"ok": true, "result": {
                    "ino": 7, "kind": "file", "size": 4096,
                    "mode": 420, "uid": 0, "gid": 0, "nlink": 1,
                    "atime_ns": 1, "mtime_ns": 2, "ctime_ns": 3,
                }}),
                "read" => json!({"ok": true, "result": {"data": ""}}),
                other => panic!("unexpected op {other}"),
            }
        });
        let client = Client::new(Config {
            endpoints: vec![endpoint],
            ..Config::default()
        })
        .unwrap();
        let error = tree_hash(&client, "/f", 1).unwrap_err();
        stop.store(true, std::sync::atomic::Ordering::Release);
        worker.join().unwrap();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("tree-hash"));
    }

    // A3-33: --wait-ready must poll the local record to READY (PRD §4.1)
    // instead of returning at LOCAL_ONLY, and report ETIMEDOUT unchanged.
    #[test]
    fn wait_local_snapshot_ready_polls_to_ready_or_timeout() {
        let (socket, stop, worker) = admin_fixture(|index, request| {
            assert_eq!(request["op"], "snap_stat");
            let state = if index < 2 { "UPLOADING" } else { "READY" };
            json!({"ok": true, "result": {"name": "s1", "state": state}})
        });
        let result = wait_local_snapshot_ready(&socket, "s1", Duration::from_secs(5)).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        let requests = worker.join().unwrap();
        assert_eq!(result["state"], "READY");
        assert!(requests.len() >= 3, "polls: {}", requests.len());

        let (socket, stop, worker) = admin_fixture(|_, _| {
            json!({"ok": true, "result": {"name": "s1", "state": "UPLOADING"}})
        });
        let error =
            wait_local_snapshot_ready(&socket, "s1", Duration::from_millis(250)).unwrap_err();
        stop.store(true, std::sync::atomic::Ordering::Release);
        worker.join().unwrap();
        assert_eq!(error.code, libc::ETIMEDOUT);
        assert!(error.message.contains("not ready"));

        // FAILED is terminal and carries the daemon's reason.
        let (socket, stop, worker) = admin_fixture(|_, _| {
            json!({"ok": true, "result": {
                "name": "s1", "state": "FAILED", "fail_reason": "object missing",
            }})
        });
        let error = wait_local_snapshot_ready(&socket, "s1", Duration::from_secs(5)).unwrap_err();
        stop.store(true, std::sync::atomic::Ordering::Release);
        worker.join().unwrap();
        assert_eq!(error.code, libc::EIO);
        assert!(error.message.contains("object missing"));
    }

    #[test]
    fn snapshot_create_local_wait_ready_polls_the_daemon() {
        let (socket, stop, worker) = admin_fixture(|index, request| {
            match request["op"].as_str().unwrap_or_default() {
                "snap_create" => json!({"ok": true, "result": {"name": "s1", "state": "LOCAL_ONLY"}}),
                "snap_stat" => {
                    let state = if index < 2 { "UPLOADING" } else { "READY" };
                    json!({"ok": true, "result": {"name": "s1", "state": state}})
                }
                other => panic!("unexpected op {other}"),
            }
        });
        let args = Args::parse(
            [
                "snapshot",
                "create",
                "/app",
                "s1",
                "--local",
                "true",
                "--wait-ready",
                "true",
                "--admin-socket",
                socket.to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        run(args).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        let requests = worker.join().unwrap();
        let ops: Vec<&str> = requests
            .iter()
            .map(|request| request["op"].as_str().unwrap())
            .collect();
        assert_eq!(ops[0], "snap_create");
        assert!(ops[1..].iter().all(|op| *op == "snap_stat"));
        assert!(ops.len() >= 3, "wait-ready must poll: {ops:?}");

        // Without --wait-ready the CLI returns the LOCAL_ONLY record at once.
        let (socket, stop, worker) = admin_fixture(|_, request| {
            assert_eq!(request["op"], "snap_create");
            json!({"ok": true, "result": {"name": "s1", "state": "LOCAL_ONLY"}})
        });
        let args = Args::parse(
            [
                "snapshot",
                "create",
                "/app",
                "s1",
                "--local",
                "true",
                "--admin-socket",
                socket.to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        run(args).unwrap();
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(worker.join().unwrap().len(), 1);

        // An invalid --wait-ready value fails EINVAL before any socket work.
        let (socket, stop, worker) = admin_fixture(|_, _| {
            panic!("invalid --wait-ready must not reach the daemon")
        });
        let args = Args::parse(
            [
                "snapshot",
                "create",
                "/app",
                "s1",
                "--local",
                "true",
                "--wait-ready",
                "maybe",
                "--admin-socket",
                socket.to_str().unwrap(),
            ]
            .into_iter()
            .map(str::to_owned),
        )
        .unwrap();
        let error = run(args).unwrap_err();
        assert_eq!(error.code, libc::EINVAL);
        assert!(error.message.contains("--wait-ready"));
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert!(worker.join().unwrap().is_empty());
    }

    #[test]
    fn fuse_contract_profile_refuses_non_writeback_local_snapshots() {
        let dir = std::env::temp_dir().join(format!("dtfs-cli-contract-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let compat_json = dir.join("compat.json");
        std::fs::write(&compat_json, r#"{"cache_profile":"compat"}"#).unwrap();
        assert_eq!(
            fuse_contract_profile_from(&compat_json).as_deref(),
            Some("compat")
        );
        let err = non_writeback_profile_error(Path::new("/mnt/fcompat"), "compat");
        assert_eq!(err.code, libc::EOPNOTSUPP);
        assert!(err.message.contains("isolated-writeback"), "{}", err.message);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn fuse_v2_engine_selection_handles_explicit_triggers_auto_and_conflicts() {
        use dtfs_fuse::v2::data_plane::DataPlaneMode;
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();

        // Default with no v2 flags stays Auto.
        assert_eq!(
            parse_fuse_engine_hint(&parse(&["mount", "/mnt"])).unwrap(),
            FuseEngineHint::Auto
        );
        // Explicit legacy forms.
        for words in [
            vec!["mount", "/mnt", "--fuse-engine", "legacy"],
            vec!["mount", "/mnt", "--data-plane", "legacy"],
            vec!["mount", "/mnt", "--direct-bos", "false"],
        ] {
            assert_eq!(
                parse_fuse_engine_hint(&parse(&words)).unwrap(),
                FuseEngineHint::ExplicitLegacy,
                "{words:?}"
            );
        }
        // Explicit v2 -> embedded by default.
        assert_eq!(
            parse_fuse_engine_hint(&parse(&["mount", "/mnt", "--fuse-engine", "v2"])).unwrap(),
            FuseEngineHint::ExplicitV2(DataPlaneMode::Embedded)
        );
        // --direct-bos true forces v2 + embedded unless --data-plane explicitly set.
        assert_eq!(
            parse_fuse_engine_hint(&parse(&["mount", "/mnt", "--direct-bos", "true"])).unwrap(),
            FuseEngineHint::ExplicitV2(DataPlaneMode::Embedded)
        );
        assert_eq!(
            parse_fuse_engine_hint(&parse(&[
                "mount",
                "/mnt",
                "--direct-bos",
                "true",
                "--data-plane",
                "clientd",
                "--clientd-addr",
                "127.0.0.1:8945",
            ]))
            .unwrap(),
            FuseEngineHint::ExplicitV2(DataPlaneMode::ExternalClientd(
                "127.0.0.1:8945".parse().unwrap()
            ))
        );
        // --data-plane clientd defaults --clientd-addr to 127.0.0.1:7945.
        assert_eq!(
            parse_fuse_engine_hint(&parse(&["mount", "/mnt", "--data-plane", "clientd"])).unwrap(),
            FuseEngineHint::ExplicitV2(DataPlaneMode::ExternalClientd(
                "127.0.0.1:7945".parse().unwrap()
            ))
        );
        // --clientd-addr alone selects v2 + ExternalClientd.
        assert_eq!(
            parse_fuse_engine_hint(&parse(&["mount", "/mnt", "--clientd-addr", "127.0.0.1:9945"]))
                .unwrap(),
            FuseEngineHint::ExplicitV2(DataPlaneMode::ExternalClientd(
                "127.0.0.1:9945".parse().unwrap()
            ))
        );
        // Any v2-only trigger option automatically selects v2.
        for (opt, val) in [
            ("--cache-dir", "/tmp/dtfs-cache"),
            ("--metrics-listen", "127.0.0.1:9100"),
            ("--fuse-workers", "8"),
            ("--fuse-passthrough", "on"),
            ("--fuse-io-uring", "off"),
            ("--fuse-splice", "auto"),
            ("--ram-write-bytes", "67108864"),
            ("--ram-read-bytes", "67108864"),
            ("--disk-cache-bytes", "1073741824"),
            ("--pack-target-bytes", "4194304"),
            ("--flush-interval-ms", "100"),
            ("--flush-dirty-bytes", "4194304"),
            ("--bos-max-concurrency", "16"),
            ("--bos-access-key-env", "MY_AK"),
            ("--bos-secret-key-env", "MY_SK"),
            ("--fuse-max-background", "256"),
            ("--fuse-writeback", "false"),
            ("--fuse-request-timeout", "120"),
        ] {
            assert_eq!(
                parse_fuse_engine_hint(&parse(&["mount", "/mnt", opt, val])).unwrap(),
                FuseEngineHint::ExplicitV2(DataPlaneMode::Embedded),
                "{opt}={val}"
            );
        }
        // Auto-selection from HTTP status JSON.
        assert_eq!(
            select_auto_fuse_engine(Some(&json!({"direct_bos": true, "metadata_only": false}))),
            SelectedFuseEngine::V2(DataPlaneMode::Embedded)
        );
        assert_eq!(
            select_auto_fuse_engine(Some(&json!({"direct_bos": false, "metadata_only": true}))),
            SelectedFuseEngine::V2(DataPlaneMode::Embedded)
        );
        assert_eq!(
            select_auto_fuse_engine(Some(&json!({"direct_bos": false, "metadata_only": false}))),
            SelectedFuseEngine::Legacy
        );
        assert_eq!(select_auto_fuse_engine(None), SelectedFuseEngine::Legacy);

        // Contradictions fail closed with EINVAL.
        for bad in [
            vec!["mount", "/mnt", "--fuse-engine", "v2", "--data-plane", "legacy"],
            vec!["mount", "/mnt", "--fuse-engine", "v2", "--direct-bos", "false"],
            vec!["mount", "/mnt", "--fuse-engine", "legacy", "--direct-bos", "true"],
            vec!["mount", "/mnt", "--fuse-engine", "legacy", "--data-plane", "embedded"],
            vec!["mount", "/mnt", "--fuse-engine", "legacy", "--cache-dir", "/tmp/c"],
            vec!["mount", "/mnt", "--data-plane", "legacy", "--fuse-workers", "4"],
            vec!["mount", "/mnt", "--direct-bos", "false", "--metrics-listen", "127.0.0.1:9100"],
            vec![
                "mount",
                "/mnt",
                "--data-plane",
                "embedded",
                "--clientd-addr",
                "127.0.0.1:7945",
            ],
        ] {
            let err = parse_fuse_engine_hint(&parse(&bad)).unwrap_err();
            assert_eq!(err.code, libc::EINVAL, "{bad:?}");
        }
    }

    #[cfg(feature = "fuse")]
    #[test]
    fn fuse_exclusive_positive_cache_requires_explicit_local_authority() {
        use dtfs_fuse::v2::data_plane::DataPlaneMode;
        let build = |extra: &[&str], exclusive: bool| {
            let args = Args::parse(
                ["mount", "/mnt/v2", "--fuse-engine", "v2"]
                    .into_iter()
                    .chain(extra.iter().copied())
                    .map(str::to_owned),
            )
            .unwrap();
            build_fuse_v2_config(
                &args,
                "http://127.0.0.1:7940",
                "127.0.0.1:7941",
                "fixture".to_owned(),
                Path::new("/mnt/v2"),
                DataPlaneMode::Embedded,
                exclusive,
                true,
                30,
            )
        };
        assert!(!build(&[], true).unwrap().exclusive_positive_cache);
        let required = [
            "--fuse-exclusive-positive-cache=true",
            "--local-backend=/tmp/fixture",
            "--coherence-endpoint=http://127.0.0.1:7942",
        ];
        assert!(build(&required, true).unwrap().exclusive_positive_cache);
        assert_eq!(build(&required, false).unwrap_err().code, libc::EINVAL);
        assert_eq!(build(&required[..2], true).unwrap_err().code, libc::EINVAL);
        let mut remote = required;
        remote[2] = "--coherence-endpoint=http://192.0.2.1:7942";
        assert_eq!(build(&remote, true).unwrap_err().code, libc::EINVAL);
    }

    #[test]
    fn fuse_v2_config_maps_all_flags_defaults_and_overrides() {
        use dtfs_fuse::v2::data_plane::DataPlaneMode;
        use dtfs_fuse::v2::fs::CoherenceMode;
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();

        // Defaults for v2 (rpc_max_connections=4, rpc_concurrency=64, ttl=1000ms, SharedCoherent).
        let args = parse(&["mount", "/mnt/v2", "--fuse-engine", "v2"]);
        let cfg = build_fuse_v2_config(
            &args,
            "http://127.0.0.1:7940/",
            "127.0.0.1:7941",
            "tok-1".into(),
            Path::new("/mnt/v2"),
            DataPlaneMode::Embedded,
            false,
            false,
            30,
        )
        .unwrap();
        assert_eq!(cfg.meta_http_endpoint, "http://127.0.0.1:7940");
        assert_eq!(cfg.meta_grpc_endpoint, "http://127.0.0.1:7941");
        assert_eq!(cfg.token, "tok-1");
        assert_eq!(cfg.root_path, "/");
        assert!(!cfg.read_only);
        assert!(!cfg.exclusive);
        assert_eq!(cfg.initial_coherence_mode, CoherenceMode::SharedCoherent);
        assert_eq!(cfg.metadata_ttl, Duration::from_millis(1000));
        assert_eq!(cfg.max_inodes, 262_144);
        assert_eq!(cfg.max_dir_entries, 524_288);
        assert_eq!(cfg.rpc_max_connections, 4);
        assert_eq!(cfg.rpc_concurrency, 64);
        assert!(!cfg.writeback_cache);
        assert!(cfg.splice);
        assert!(cfg.passthrough);
        assert!(cfg.io_uring);
        assert_eq!(cfg.request_timeout_secs, 300);
        assert_eq!(cfg.metrics_listen, None);
        assert_eq!(cfg.clientd_config.server_http, "http://127.0.0.1:7940");
        assert_eq!(cfg.clientd_config.token.as_deref(), Some("tok-1"));
        assert!(!cfg.clientd_config.cache_dir.is_empty());

        // Full explicit overrides (including --exclusive without isolated-writeback and --read-only).
        let args = parse(&[
            "mount",
            "/mnt/v2",
            "--fuse-engine",
            "v2",
            "--root",
            "/sub",
            "--exclusive",
            "true",
            "--read-only",
            "true",
            "--allow-other",
            "true",
            "--cache-dir",
            "/tmp/custom-v2-cache",
            "--ram-write-bytes",
            "134217728",
            "--ram-read-bytes",
            "67108864",
            "--disk-cache-bytes",
            "2147483648",
            "--pack-target-bytes",
            "4194304",
            "--flush-interval-ms",
            "150",
            "--flush-dirty-bytes",
            "4194304",
            "--bos-max-concurrency",
            "24",
            "--bos-access-key-env",
            "CUSTOM_BOS_AK",
            "--bos-secret-key-env",
            "CUSTOM_BOS_SK",
            "--fuse-workers",
            "12",
            "--fuse-max-background",
            "256",
            "--fuse-writeback",
            "false",
            "--fuse-splice",
            "off",
            "--fuse-passthrough",
            "false",
            "--fuse-io-uring",
            "on",
            "--fuse-request-timeout",
            "180",
            "--metrics-listen",
            "127.0.0.1:9199",
            "--coherence-endpoint",
            "127.0.0.1:17930",
            "--coherence-lease-ttl-secs",
            "90",
            "--metadata-ttl-ms",
            "5000",
            "--max-entries",
            "100000",
            "--rpc-connections",
            "8",
            "--rpc-concurrency",
            "128",
        ]);
        let cfg = build_fuse_v2_config(
            &args,
            "http://127.0.0.1:7940",
            "http://127.0.0.1:7941",
            "tok-2".into(),
            Path::new("/mnt/v2"),
            DataPlaneMode::Embedded,
            true,
            true,
            45,
        )
        .unwrap();
        assert_eq!(cfg.root_path, "/sub");
        assert!(cfg.exclusive);
        assert!(cfg.read_only);
        assert!(cfg.allow_other);
        assert_eq!(cfg.initial_coherence_mode, CoherenceMode::SingleWriter);
        assert_eq!(cfg.clientd_config.cache_dir, "/tmp/custom-v2-cache");
        assert_eq!(cfg.clientd_config.ram_write_bytes, 134_217_728);
        assert_eq!(cfg.clientd_config.ram_read_bytes, 67_108_864);
        assert_eq!(cfg.clientd_config.disk_cache_bytes, 2_147_483_648);
        assert_eq!(cfg.clientd_config.pack_target_bytes, 4_194_304);
        assert_eq!(cfg.clientd_config.flush_interval_ms, 150);
        assert_eq!(cfg.clientd_config.flush_dirty_bytes, 4_194_304);
        assert_eq!(cfg.clientd_config.bos_max_concurrency, 24);
        assert_eq!(cfg.clientd_config.bos_access_key_env, "CUSTOM_BOS_AK");
        assert_eq!(cfg.clientd_config.bos_secret_key_env, "CUSTOM_BOS_SK");
        assert_eq!(cfg.fuse_workers, 12);
        assert_eq!(cfg.max_background, 256);
        assert_eq!(cfg.congestion_threshold, 192);
        assert!(!cfg.writeback_cache);
        assert!(!cfg.splice);
        assert!(!cfg.passthrough);
        assert!(cfg.io_uring);
        assert_eq!(cfg.request_timeout_secs, 180);
        assert_eq!(cfg.metrics_listen, Some("127.0.0.1:9199".parse().unwrap()));
        assert_eq!(
            cfg.coherence_endpoint.as_deref(),
            Some("http://127.0.0.1:17930")
        );
        assert_eq!(cfg.coherence_lease_ttl_secs, 90);
        assert_eq!(cfg.metadata_ttl, Duration::from_millis(5000));
        assert_eq!(cfg.max_inodes, 100_000);
        assert_eq!(cfg.max_dir_entries, 200_000);
        assert_eq!(cfg.rpc_max_connections, 8);
        assert_eq!(cfg.rpc_concurrency, 128);
        assert_eq!(cfg.rpc_timeout, Duration::from_secs(45));
    }

    #[test]
    fn fuse_v2_rpc_endpoint_normalization_handles_bare_and_url_forms() {
        assert_eq!(
            normalize_rpc_endpoint("127.0.0.1:7941").unwrap(),
            "http://127.0.0.1:7941"
        );
        assert_eq!(
            normalize_rpc_endpoint("http://127.0.0.1:7941").unwrap(),
            "http://127.0.0.1:7941"
        );
        assert_eq!(
            normalize_rpc_endpoint("http://127.0.0.1:7941/").unwrap(),
            "http://127.0.0.1:7941"
        );
        assert_eq!(
            normalize_rpc_endpoint("https://meta.internal:7941/").unwrap(),
            "https://meta.internal:7941"
        );
        for bad in ["", "   ", "http://", "ftp://127.0.0.1:7941", "127.0.0.1 7941"] {
            assert_eq!(normalize_rpc_endpoint(bad).unwrap_err().code, libc::EINVAL, "{bad:?}");
        }
    }

    #[test]
    fn fuse_v2_flags_fail_closed_on_invalid_values_and_non_fuse_commands() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();

        // Rejected on non-mount and kernel mount commands.
        for words in [
            vec!["stat", "/", "--fuse-engine", "v2"],
            vec!["mount", "/mnt", "--driver", "kernel", "--fuse-engine", "v2"],
            vec!["mount", "/mnt", "--driver", "kernel", "--cache-dir", "/tmp/c"],
            vec!["ls", "/", "--metrics-listen", "127.0.0.1:9100"],
        ] {
            let err = run(parse(&words)).unwrap_err();
            assert_eq!(err.code, libc::EINVAL, "{words:?}");
            assert!(err.message.contains("FUSE mounts"), "{words:?}: {}", err.message);
        }

        // Invalid values for every v2 flag fail with EINVAL before any I/O.
        for (opt, val) in [
            ("--fuse-engine", "v3"),
            ("--direct-bos", "yes"),
            ("--data-plane", "unknown"),
            ("--clientd-addr", "not-an-addr"),
            ("--metrics-listen", "bad:addr"),
            ("--coherence-endpoint", "ftp://127.0.0.1:17930"),
            ("--coherence-lease-ttl-secs", "5"),
            ("--coherence-lease-ttl-secs", "301"),
            ("--fuse-workers", "0"),
            ("--fuse-workers", "33"),
            ("--fuse-max-background", "0"),
            ("--fuse-max-background", "70000"),
            ("--fuse-writeback", "yes"),
            ("--fuse-splice", "maybe"),
            ("--fuse-passthrough", "1"),
            ("--fuse-io-uring", "yes"),
            ("--fuse-request-timeout", "70000"),
            ("--ram-write-bytes", "0"),
            ("--pack-target-bytes", "0"),
            ("--flush-interval-ms", "0"),
            ("--flush-dirty-bytes", "0"),
            ("--bos-max-concurrency", "0"),
            ("--bos-max-concurrency", "2000"),
            ("--bos-access-key-env", "BAD=NAME"),
            ("--bos-secret-key-env", ""),
            ("--cache-dir", ""),
            ("--read-only", "maybe"),
            ("--metadata-ttl-ms", "30001"),
            ("--max-entries", "0"),
        ] {
            let words = if opt == "--fuse-engine" {
                vec!["mount", "/not-a-test-mount", opt, val]
            } else {
                vec!["mount", "/not-a-test-mount", "--fuse-engine", "v2", opt, val]
            };
            let err = run(parse(&words)).unwrap_err();
            assert_eq!(err.code, libc::EINVAL, "{opt}={val}: {}", err.message);
        }

        // Legacy FUSE still rejects --read-only with the legacy kernel-only error.
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--fuse-engine",
            "legacy",
            "--read-only",
            "true",
        ]))
        .unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert!(err.message.contains("kernel-only"), "{}", err.message);
    }

    #[test]
    fn fuse_v2_enforces_allow_weakened_fsync_on_explicit_and_auto_direct_bos() {
        let (endpoint, stop, worker) = rpc_fixture(|_, request| {
            assert_eq!(request["op"], "status");
            json!({
                "ok": true,
                "result": {
                    "direct_bos": true,
                    "metadata_only": true,
                    "fsync_policy": "memory"
                }
            })
        });
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();

        // Explicit --fuse-engine v2 with --exclusive true and --read-only true reaches fsync gate
        // and refuses fsync=memory without --allow-weakened-fsync true (A01-C3).
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--fuse-engine",
            "v2",
            "--endpoint",
            &endpoint,
            "--exclusive",
            "true",
            "--read-only",
            "true",
        ]))
        .unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert!(
            err.message.contains("allow-weakened-fsync"),
            "expected fsync refusal, got: {}",
            err.message
        );

        // Default --fuse-engine auto probes HTTP status, detects direct_bos=true, selects v2
        // (accepting --exclusive true and --read-only true without isolated-writeback), and
        // enforces the same fsync=memory gate!
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--endpoint",
            &endpoint,
            "--exclusive",
            "true",
            "--read-only",
            "true",
        ]))
        .unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert!(
            err.message.contains("allow-weakened-fsync"),
            "expected auto-selected v2 fsync refusal, got: {}",
            err.message
        );

        stop.store(true, std::sync::atomic::Ordering::Release);
        let requests = worker.join().unwrap();
        assert_eq!(requests.len(), 2, "each mount should issue exactly one status RPC");
    }

    #[test]
    fn default_v2_cache_dir_isolates_distinct_mountpoints_and_normalizes_same_mount() {
        let dir_a = default_v2_cache_dir(Path::new("/mnt/dtfs-a"));
        let dir_b = default_v2_cache_dir(Path::new("/mnt/dtfs-b"));
        assert_ne!(dir_a, dir_b, "distinct mountpoints must not share a cache dir");
        assert_eq!(
            dir_a,
            default_v2_cache_dir(Path::new("/mnt/dtfs-a/")),
            "trailing slash must hash identically"
        );
        assert_eq!(
            dir_a,
            default_v2_cache_dir(Path::new("/mnt//./dtfs-a")),
            "redundant separators must hash identically"
        );
        let leaf = Path::new(&dir_a).file_name().unwrap().to_str().unwrap();
        assert_eq!(leaf.len(), 16);
        assert!(leaf.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn acquire_v2_cache_dir_lock_prevents_concurrent_live_mount_collision() {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-cli-v2-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let first = acquire_v2_cache_dir_lock(&dir).unwrap();
        let err = acquire_v2_cache_dir_lock(&dir).unwrap_err();
        assert_eq!(err.code, libc::EBUSY);
        assert!(err.message.contains("--cache-dir"), "{}", err.message);
        drop(first);
        let second = acquire_v2_cache_dir_lock(&dir).unwrap();
        drop(second);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn normalize_mount_path_without_stat_handles_symlinks_and_nonexistent_leaf() {
        use std::os::unix::fs::symlink;
        assert_eq!(
            normalize_mount_path_without_stat(Path::new("/mnt//a/./b/../c/")),
            std::path::PathBuf::from("/mnt/a/c")
        );
        assert_eq!(
            normalize_mount_path_without_stat(Path::new("/")),
            std::path::PathBuf::from("/")
        );
        let root = std::env::temp_dir().join(format!(
            "dtfs-cli-norm-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let real_parent = root.join("real-parent");
        std::fs::create_dir_all(&real_parent).unwrap();
        let link_parent = root.join("link-parent");
        symlink(&real_parent, &link_parent).unwrap();
        let canon_real_parent = std::fs::canonicalize(&real_parent).unwrap();
        // Parent symlink resolves without requiring leaf to exist or be stat'able.
        assert_eq!(
            normalize_mount_path_without_stat(&link_parent.join("dead-mount")),
            canon_real_parent.join("dead-mount")
        );
        // Final symlink pointing to a non-existent/unstatable mount target resolves via read_link.
        let link_leaf = root.join("link-leaf");
        symlink(real_parent.join("dead-target"), &link_leaf).unwrap();
        assert_eq!(
            normalize_mount_path_without_stat(&link_leaf),
            canon_real_parent.join("dead-target")
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn unmount_lazy_flag_parses_all_forms_and_rejects_non_unmount() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();
        // Bare --lazy before positional MOUNTPOINT must not swallow MOUNTPOINT.
        let a = parse(&["unmount", "--lazy", "/mnt/dead"]);
        assert_eq!(a.words, vec!["unmount", "/mnt/dead"]);
        assert_eq!(a.opt("lazy", "false"), "true");
        let b = parse(&["unmount", "/mnt/dead", "--lazy"]);
        assert_eq!(b.words, vec!["unmount", "/mnt/dead"]);
        assert_eq!(b.opt("lazy", "false"), "true");
        let c = parse(&["unmount", "/mnt/dead", "--lazy", "false"]);
        assert_eq!(c.words, vec!["unmount", "/mnt/dead"]);
        assert_eq!(c.opt("lazy", "true"), "false");
        let d = parse(&["unmount", "/mnt/dead", "--lazy=maybe"]);
        assert_eq!(run(d).unwrap_err().code, libc::EINVAL);
        let non_unmount = parse(&["mount", "/not-a-test-mount", "--lazy"]);
        let err = run(non_unmount).unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert!(err.message.contains("--lazy"), "{}", err.message);
    }

    #[test]
    fn fuse_mount_rejects_kernel_data_server_and_validates_v2_root() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--kernel-data-server",
            "127.0.0.1:7945",
        ]))
        .unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert!(err.message.contains("kernel-only"), "{}", err.message);

        assert_eq!(validate_mount_root("/").unwrap(), "/");
        assert_eq!(validate_mount_root("/work").unwrap(), "/work");
        assert_eq!(validate_mount_root("/work/sub/").unwrap(), "/work/sub");
        for bad in ["", "work", "/.", "/..", "/a/./b", "/a/../b", "//a", "/a//b", "///"] {
            assert_eq!(
                validate_mount_root(bad).unwrap_err().code,
                libc::EINVAL,
                "expected EINVAL for --root {bad:?}"
            );
            let err = run(parse(&[
                "mount",
                "/not-a-test-mount",
                "--fuse-engine",
                "v2",
                "--root",
                bad,
            ]))
            .unwrap_err();
            assert_eq!(err.code, libc::EINVAL, "run --root {bad:?}: {}", err.message);
        }
    }

    #[test]
    fn fuse_v2_ignored_legacy_flags_and_rpc_endpoint_derivation() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();
        let args = parse(&[
            "mount",
            "/mnt/v2",
            "--fuse-engine",
            "v2",
            "--cache-profile",
            "compat",
            "--cache-disk",
            "/tmp/d",
            "--cache-bytes",
            "1048576",
            "--data-transport",
            "raw-http",
            "--snap-admin",
            "auto",
            "--prefetch",
            "false",
        ]);
        let ignored = ignored_legacy_flags_for_v2(&args);
        for flag in [
            "cache-profile",
            "cache-disk",
            "cache-bytes",
            "data-transport",
            "snap-admin",
            "prefetch",
        ] {
            assert!(ignored.contains(&flag), "missing {flag} in {ignored:?}");
        }

        // Explicit --rpc-endpoint wins with no warning.
        assert_eq!(
            resolve_default_rpc_endpoint(Some("192.0.2.2:7941"), "http://192.0.2.1:7940", None),
            ("192.0.2.2:7941".to_owned(), None)
        );
        // Server status rpc_endpoint / wildcard fuse_listen is honored.
        assert_eq!(
            resolve_default_rpc_endpoint(
                None,
                "http://192.0.2.23:7940",
                Some(&json!({"rpc_endpoint": "192.0.2.23:7941"})),
            ),
            ("192.0.2.23:7941".to_owned(), None)
        );
        assert_eq!(
            resolve_default_rpc_endpoint(
                None,
                "http://192.0.2.23:7940",
                Some(&json!({"fuse_listen": "0.0.0.0:7941"})),
            ),
            ("192.0.2.23:7941".to_owned(), None)
        );
        // Non-loopback --endpoint without --rpc-endpoint derives host:7921 + warning.
        let (derived, warn) =
            resolve_default_rpc_endpoint(None, "http://192.0.2.23:7940", None);
        assert_eq!(derived, "192.0.2.23:7921");
        assert!(warn.as_deref().unwrap_or("").contains("192.0.2.23:7921"));
        // Loopback --endpoint stays on default with no warning.
        assert_eq!(
            resolve_default_rpc_endpoint(None, "http://127.0.0.1:7940", None),
            (dtfs_client::DEFAULT_RPC_ENDPOINT.to_owned(), None)
        );
    }

    #[test]
    fn fuse_v2_auto_engine_rejects_metadata_only_writeback_and_propagates_status_errors() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();
        // 1) metadata_only server with explicit legacy writeback flag fails with clear EINVAL.
        let (endpoint, stop, worker) = rpc_fixture(|_, request| {
            assert_eq!(request["op"], "status");
            json!({
                "ok": true,
                "result": {
                    "direct_bos": true,
                    "metadata_only": true,
                    "fsync_policy": "durable"
                }
            })
        });
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--endpoint",
            &endpoint,
            "--cache-profile",
            "isolated-writeback",
            "--root",
            "/work",
            "--writeback-flush-ms",
            "4",
        ]))
        .unwrap_err();
        assert_eq!(err.code, libc::EINVAL);
        assert!(err.message.contains("metadata_only"), "{}", err.message);
        stop.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(worker.join().unwrap().len(), 1);

        // 2) Auth failure from status RPC propagates immediately instead of falling back to Legacy.
        let (auth_ep, auth_stop, auth_worker) = rpc_fixture(|_, _| {
            json!({
                "ok": false,
                "error": { "code": libc::EACCES, "message": "invalid token" }
            })
        });
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--endpoint",
            &auth_ep,
        ]))
        .unwrap_err();
        assert_eq!(err.code, libc::EACCES, "got: {}", err.message);
        auth_stop.store(true, std::sync::atomic::Ordering::Release);
        assert_eq!(auth_worker.join().unwrap().len(), 1);

        // 3) Unreachable endpoint in Auto mode propagates error instead of dialing default 127.0.0.1:7921.
        let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_addr = closed.local_addr().unwrap();
        drop(closed);
        let err = run(parse(&[
            "mount",
            "/not-a-test-mount",
            "--endpoint",
            &format!("http://{closed_addr}"),
            "--timeout-seconds",
            "2",
        ]))
        .unwrap_err();
        assert!(
            err.message.contains("auto-detect FUSE engine"),
            "expected auto-detect propagation, got code={} msg={}",
            err.code,
            err.message
        );
    }

    #[test]
    fn fuse_v2_contract_sidecar_matches_stable_json_schema_and_cleans_up() {
        let parse =
            |words: &[&str]| Args::parse(words.iter().map(|w| (*w).to_owned())).unwrap();
        let mnt = std::env::temp_dir().join(format!(
            "dtfs-cli-v2-contract-mnt-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&mnt).unwrap();
        let args = parse(&["mount", mnt.to_str().unwrap(), "--fuse-engine", "v2"]);
        let cfg = build_fuse_v2_config(
            &args,
            "http://127.0.0.1:7940",
            "127.0.0.1:7941",
            "tok".into(),
            &mnt,
            dtfs_fuse::v2::data_plane::DataPlaneMode::Embedded,
            true,
            true,
            30,
        )
        .unwrap();
        let (line, doc) = build_v2_mount_contract(
            &cfg,
            Some("durable".into()),
            vec!["direct_bos".into(), "fuse_grpc".into()],
        );
        assert!(line.contains("driver=fuse"), "{line}");
        assert!(line.contains("claim=exclusive"), "{line}");
        let guard = publish_v2_mount_contract(&mnt, &line, &doc);
        let published = guard.0.clone().expect("contract sidecar should publish");
        assert!(published.exists());
        let loaded = load_mount_contract(&published).unwrap();
        let stable = stable_contract_json(&loaded, &published).unwrap();
        assert_eq!(stable["driver"], "fuse");
        assert_eq!(stable["fsync"], "durable");
        assert_eq!(stable["cache_profile"], "direct-bos-embedded");
        assert_eq!(stable["claim"], "exclusive");
        assert_eq!(stable["exclusive"], true);
        assert_eq!(stable["write_ack"], "client-page-cache");
        assert_eq!(stable["server_fsync"], "durable");
        assert_eq!(stable["interfaces"], json!(["direct_bos", "fuse_grpc"]));
        drop(guard);
        assert!(!published.exists(), "ContractFileGuard must remove sidecar on drop");
        let _ = std::fs::remove_dir_all(&mnt);
    }
}

/// Recursive, parallel content digest of a server path (CHK-GC lane, A9 t1
/// read-back): walk `list`, hash each file's content with `--parallel`
/// workers, and emit a deterministic aggregate over path/kind/mode/size/content.
fn tree_hash(client: &Client, path: &str, parallel: usize) -> Result<Value> {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let started = std::time::Instant::now();
    let root = client.stat_idempotent(path)?;
    let root_path = path.trim_end_matches('/');
    let root_path = if root_path.is_empty() { "/" } else { root_path };
    let mut files: Vec<(String, u64, u32, u64)> = Vec::new();
    let mut links: Vec<(String, u32, String)> = Vec::new();
    let mut dirs: u64 = 0;
    match root.kind.as_str() {
        "file" => files.push((root_path.to_owned(), root.ino, root.mode, root.size)),
        "symlink" => {
            let target = client
                .rpc_idempotent("readlink", json!({"ino": root.ino}))?
                .get("target")
                .and_then(Value::as_str)
                .unwrap_or_default()
                .to_owned();
            links.push((root_path.to_owned(), root.mode, target));
        }
        "dir" => {
            let mut stack = vec![(root.ino, root_path.to_owned())];
            while let Some((ino, prefix)) = stack.pop() {
                let entries = client.rpc_idempotent("list", json!({"ino": ino}))?;
                for entry in entries.as_array().map(Vec::as_slice).unwrap_or_default() {
                    let name = entry.get("name").and_then(Value::as_str).unwrap_or_default();
                    let stat = entry.get("stat").unwrap_or(&Value::Null);
                    let Some(child_ino) = stat.get("ino").and_then(Value::as_u64) else {
                        continue;
                    };
                    let child = format!("{}/{}", prefix.trim_end_matches('/'), name);
                    match stat.get("kind").and_then(Value::as_str).unwrap_or_default() {
                        "dir" => {
                            dirs += 1;
                            stack.push((child_ino, child));
                        }
                        "file" => files.push((
                            child,
                            child_ino,
                            stat.get("mode").and_then(Value::as_u64).unwrap_or(0) as u32,
                            stat.get("size").and_then(Value::as_u64).unwrap_or(0),
                        )),
                        "symlink" => {
                            let target = client
                                .rpc_idempotent("readlink", json!({"ino": child_ino}))?
                                .get("target")
                                .and_then(Value::as_str)
                                .unwrap_or_default()
                                .to_owned();
                            links.push((
                                child,
                                stat.get("mode").and_then(Value::as_u64).unwrap_or(0) as u32,
                                target,
                            ));
                        }
                        _ => {}
                    }
                }
            }
        }
        other => {
            return Err(Error::new(
                libc::EINVAL,
                format!("tree-hash: unsupported kind {other}"),
            ))
        }
    }
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let total_files = files.len();
    let total_bytes: u64 = files.iter().map(|entry| entry.3).sum();
    let next = AtomicUsize::new(0);
    let digests: std::sync::Mutex<Vec<(usize, String)>> =
        std::sync::Mutex::new(Vec::with_capacity(total_files));
    let workers = parallel.max(1).min(total_files.max(1));
    std::thread::scope(|scope| -> Result<()> {
        let mut handles = Vec::with_capacity(workers);
        for _ in 0..workers {
            let client = client.clone();
            let files = &files;
            let next = &next;
            let digests = &digests;
            handles.push(scope.spawn(move || -> Result<()> {
                loop {
                    let index = next.fetch_add(1, Ordering::Relaxed);
                    let Some((path, ino, _, size)) = files.get(index) else {
                        return Ok(());
                    };
                    let mut hasher = Sha256::new();
                    let mut offset = 0u64;
                    while offset < *size {
                        let take = ((*size - offset) as usize).min(1 << 20);
                        // Idempotent read: a transport RST reconnects and
                        // resends inside the configured budget instead of
                        // failing the whole tree hash.
                        let bytes = client.read_idempotent(
                            json!({"ino": ino, "offset": offset, "size": take}),
                            take,
                        )?;
                        // A3-11: advance by the bytes actually returned, not
                        // the requested size — a concurrent truncate yields a
                        // short (or empty) reply, and stepping by `take` would
                        // skip the unread remainder and hash less than the
                        // recorded size. An empty reply before `size` is a
                        // real EOF (`get()` rejects it the same way), never a
                        // successful short file.
                        if bytes.is_empty() {
                            return Err(Error::new(
                                libc::EIO,
                                format!("tree-hash: unexpected EOF reading {path}"),
                            ));
                        }
                        hasher.update(&bytes);
                        offset += bytes.len() as u64;
                    }
                    digests
                        .lock()
                        .map_err(|_| Error::new(libc::EIO, "tree-hash lock poisoned"))?
                        .push((index, hex::encode(hasher.finalize())));
                }
            }));
        }
        for handle in handles {
            handle
                .join()
                .map_err(|_| Error::new(libc::EIO, "tree-hash worker panicked"))??;
        }
        Ok(())
    })?;
    let mut by_index = vec![String::new(); total_files];
    for (index, digest) in digests.into_inner().map_err(|_| Error::new(libc::EIO, "lock"))? {
        by_index[index] = digest;
    }
    let mut lines: Vec<String> = Vec::with_capacity(total_files + links.len());
    for (index, (path, _, mode, size)) in files.iter().enumerate() {
        lines.push(format!("file\0{path}\0{mode:o}\0{size}\0{}", by_index[index]));
    }
    for (path, mode, target) in &links {
        let digest = hex::encode(Sha256::digest(target.as_bytes()));
        lines.push(format!("symlink\0{path}\0{mode:o}\0{}\0{digest}", target.len()));
    }
    let aggregate = tree_hash_aggregate(&mut lines);
    let elapsed = started.elapsed();
    let files_per_second = if elapsed.as_secs_f64() > 0.0 {
        total_files as f64 / elapsed.as_secs_f64()
    } else {
        0.0
    };
    Ok(json!({
        "path": root_path,
        "files": total_files,
        "dirs": dirs,
        "symlinks": links.len(),
        "bytes": total_bytes,
        "parallel": workers,
        "aggregate_sha256": aggregate,
        "elapsed_ms": elapsed.as_millis() as u64,
        "files_per_second": files_per_second.round() as u64,
    }))
}
