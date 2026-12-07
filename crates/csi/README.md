# DTFS CSI service

The binary serves CSI 1.9 over a mode-0600 Unix socket. Identity, controller and
node interfaces share a backend DTFS RPC endpoint. Provisioning uses deterministic
IDs; requests with the same name but different parameters are rejected. Registry
writes use fsync+rename+parent fsync on an independent persistent volume, with
an exclusive process lock. Provisioning intents are recorded before remote writes.

Required environment: DTFS_CSI_SOCKET (absolute Unix path), DTFS_CSI_STATE
(absolute state JSON path), DTFS_ENDPOINT, DTFS_TOKEN_FILE, DTFS_NODE_ID.
DTFS_CLIENT_BINARY defaults to `dtfs`. Keep the token out of command-line values.

Controller supports file volumes, clones, durable snapshots, capacity and quota
expansion. Node stage runs the real DTFS FUSE process or guarded native kernel mount and checks mountinfo before
success; publish creates a bind mount, optionally read-only. Ownership records
prevent idempotence from silently accepting a different mounted volume. Unstage
refuses volumes that still have published targets. No block attach is advertised.

Mount parameters: `driver=fuse|kernel`, `cache_bytes`, `read_bps`, `write_bps`,
`read_percent`, `write_percent`, `link_capacity_bps`, and `list_entries`.
FUSE also accepts `data_transport=raw-http|raw-batch-http|raw-rw-batch-http`
and `max_inflight` from 1 to 64. Omitting both keeps the CLI defaults. The
client checks the authority's capabilities before mounting. These options
use the administrator's existing endpoint and the default FUSE cache profile.
Percentages require an explicitly measured link capacity; simultaneous absolute
and percentage limits take the smaller value. Rates are bit/s, zero pauses,
absence means unlimited. Listing limits are applied on the server. Unknown
parameters fail closed. Kernel additionally accepts `rpc_slots` (1..64) and requires cache_bytes in 4KiB..1TiB; the kernel further rejects budgets that cannot cover the selected fixed RPC slot pool and minimum metadata/pages. Kernel read/write limits are passed to the module in bit/s and aggregate across its RPC slots; percentages use the same explicit measured-capacity/minimum rule as FUSE. Durable-mode selection is not implemented.
Node-wide aggregate allocation across independent PVCs remains incomplete; each
client does enforce its aggregate connection limit. No kernel fallback is hidden.

The controller state file is single writer: deploy one controller process; do not
point multiple replicas at the same JSON file. HA controller registry and robust
crash recovery between a remote operation and local registry commit remain work
items. In particular an unrecorded existing mount is rejected for manual recovery,
never adopted or unmounted blindly. This implementation has not run csi-sanity or
real kubelet lifecycle acceptance, so it is not a production-ready CSI release.

## B11 capability ledger (`--print-capabilities`)

`dtfs-csi --print-capabilities` prints a deterministic JSON document
(`schema: dtfs-csi.capabilities/v1`) without reading any environment or
backend. It carries the advertised plugin/controller/node capability sets and
one row per CSI RPC with `verdict` (`supported` / `not-applicable` /
`not-advertised`), the covering capability enum values, and the reason. The
same table (`crates/csi/src/capabilities.rs`) generates the three capability
RPC responses and the UNIMPLEMENTED status messages, so the manifest cannot
drift from what the plugin answers; the alpha GroupController service is
listed as unserved. A unit test parses the vendored `proto/csi.proto` and
fails if a proto upgrade adds an RPC the ledger does not classify (B11-C4: no
silent skips of any RPC).

`VolumeSnapshot.ready_to_use` is true only after the backend confirms the
snapshot durable (`durable:true`, i.e. the checkpointed/S3-backed snapshot
table). Local-only, uploading, failed, and READY-without-`durable:true`
records report false, and `CreateVolume` from such a snapshot fails closed
with FAILED_PRECONDITION instead of restoring non-durable bytes. Legacy
synchronous records (empty state, no `durable` field) stay ready.

## Per-PV `df` (kernel `statfs_usage=path`)

A `.csidata` PV is a bind mount of one `/.csidata/<id8>` directory under the
node's single DTFS mount. `NodeGetVolumeStats` calls `statvfs(3)` on the
volume path, so per-PV numbers come entirely from the mount's statfs scope:
when the node mount is created with `statfs_usage=path`
(prd/csi-per-pv-df.md), the kernel answers statfs from the queried dentry's
subtree and two PV bind mounts of the same mount report their own `used`.
The default mount option is `statfs_usage=mount_root` (pre-feature behaviour:
every PV reports the mount-root subtree), so enabling the feature requires no
CSI change — only the node's mount string. Total capacity stays the K-08
1024 TiB and `used` keeps the K-14 USAGE cache semantics (60 s TTL,
`warming` = 0). The two-PV isolation case is proven by the kernel VM gate
(`tests/kernel/vm-srv`, `MARK:perpv-*`), not by the CSI unit tests, which
cannot mount DTFS in the build container.

## Kubelet plugin registration

The node DaemonSet no longer depends on a `node-driver-registrar` sidecar.
When started with `--registration-socket <path>` (or
`DTFS_REGISTRATION_SOCKET`), `dtfs-csi` creates a registrar-style
`<driver>-reg.sock` UDS itself (mode 0666, removed on exit), serves the k8s
`pluginregistration` service and answers `GetInfo` with
the 4-field schema `{type: "CSIPlugin", name: csi.dtfs.io, endpoint: <plugin-socket>, versions: ["1.0.0"]}`. Kubelet reads field 1 as the handler type and field 2 as the CSI
driver name; version
entries must be semver (kubelet rejects `"v1"` with `illegal version string
"v1"`; a working CDS socket reports `"1.0.0"`). `NotifyRegistrationStatus` is
accepted and logged. The `.csidata` render starts the node process with
`--registration-socket /registration/csi.dtfs.io-reg.sock
--plugin-socket /plugin/csi.sock` matching the `registration-dir`
(`/var/lib/kubelet/plugins_registry`) and `plugin-dir` mounts; legacy mode
keeps the historical `/csi` mount and does not enable registration.

## Kubelet UDS authority interoperability

kubelet's grpc-go (1.72.x) sends the URL-encoded Unix-socket path as the
HTTP/2 `:authority` pseudo-header (for example
`:authority: %2Fvar%2Flib%2Fkubelet%2Fplugins_registry%2Fcsi.sock`). The
Rust `http` crate rejects that value as an invalid authority, and upstream
h2 resets the stream with `PROTOCOL_ERROR` before any user-space code sees
it; both the registration socket and the CSI main socket are affected.

`dtfs-csi` therefore serves the real tonic services on private internal
sockets (0600) under `<state_dir>/internal/` (override
`DTFS_CSI_INTERNAL_DIR`), never under `/var/lib/kubelet/plugins_registry` or
`/var/lib/kubelet/plugins` — kubelet treats *every* socket in those trees as
a registration endpoint. The public sockets are served by `udsguard`, an h2
guard that rewrites `:authority` to `localhost` and relays every other
header, DATA chunk and trailer to the internal socket over an h2 client
connection. The private directory is created 0700 and removed on shutdown.

Because h2 0.3.27 itself validates the authority before the guard runs, this
workspace carries a minimal fork at `third_party/h2` (single delta documented
in `third_party/h2/README.patch.md`): invalid authorities are dropped from
the request instead of resetting the stream, and the guard supplies
`localhost` upstream. Remove the fork once upstream h2 tolerates the
kubelet form.

## Native client node contract

`DTFS_ENDPOINT` and `DTFS_TOKEN_FILE` are required only when the Rust HTTP
control plane is used (kernel driver inode resolution, controller RPCs). A
bind-only kernel node starts without both (setting only one is a
configuration error): `Probe` is ready, bind mounts work, and kernel/HTTP
paths fail with a clear precondition error. The kernel guard variables below
apply only to `driver=kernel`.

The node administrator must set both `DTFS_KERNEL_SERVER=IPv4:port` and
`DTFS_KERNEL_GUARD_BINARY=/opt/dtfs/kernel/preflight.py`. The HTTP control endpoint
remains `DTFS_ENDPOINT`; native port is never inferred. Neither the native endpoint
nor guard path can be overridden by a StorageClass or volume context, preventing
credentials from being redirected to a volume-supplied host.

Before every native NodeStage and NodePublish, CSI executes the administrator-owned
regular executable guard with `--node-name <DTFS_NODE_ID> --operation mount`.
The guard must independently query live CCE/BCC/Kubernetes identity and isolation;
CSI rejects any nonzero exit, >16KiB output, >30s execution, mismatched node/kernel,
empty provider ID, false spot/exclusive, or evidence older than 30s (Unix seconds).
The fixed target is the node's exact Linux 5.15 release. The guard and its parent
directories cannot be group/other writable or symlinks. Missing cloud evidence,
credentials or permissions fails closed. CSI never loads or unloads a module.

An administrator first loads `dtfs.ko` through the dedicated Spot load guard.
The CLI opens the existing token file, resolves the root inode via HTTP, and calls
`libc::mount` itself with only `token_fd=<fd>` in mount options. The credential is
never placed in a subprocess argument or mount data. The fd stays alive for the
mount syscall. Native success exits zero; FUSE success remains a foreground child.
Mount ownership records distinguish `dtfs` and `fuse.dtfs` exactly and preserve
parameters so an idempotent request cannot adopt another driver's mount.

Unstage permits safe cleanup without re-attestation and never force/lazy unmounts.
Actual Spot mount/CSI lifecycle tests have not run; pure validation test assets do
not prove cloud isolation, kernel correctness or storage performance.
