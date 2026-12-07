# DTFS CSI Driver Helm Chart (`v0.2.1`)

Helm chart for installing the DTFS CSI Controller Deployment and Node DaemonSet with selective driver deployment, node-wide shared host mount points (whole-node IO deduplication), and per-mountpoint resource/cache/rate-limit controls.

## Selective Driver Installation (`driver.mode`)

Only the requested driver image is rendered and pulled on nodes — unused driver binaries and runtime packages are never downloaded:

| `driver.mode` | Node Containers | Image Pulled | Notes |
| --- | --- | --- | --- |
| `kernel` | `csi-kernel` | `registry.example.com/dtfs/dtfs-csi-kernel@sha256:...` | Zero `fuse3`/`libfuse3`, zero `/dev/fuse`; rejects `driver=fuse` PVCs fail-closed. |
| `fuse` | `csi-fuse` | `registry.example.com/dtfs/dtfs-csi-fuse@sha256:...` | Zero `dtfs-clientd`, zero `/opt/dtfs/kernel`; rejects `driver=kernel` PVCs fail-closed. |
| `both` | `csi-kernel` + `csi-fuse` | Separate `dtfs-csi-kernel` and `dtfs-csi-fuse` images | Single `CSIDriver` socket with internal UDS delegation for FUSE RPCs. |

### Install Examples

```bash
# Kernel-only node DaemonSet (pulls ONLY dtfs-csi-kernel)
helm upgrade --install dtfs-csi src/dtfs/charts/dtfs-csi \
  -n dtfs-system --create-namespace \
  --set driver.mode=kernel \
  --set-string 'node.nodeSelector.dtfs\.io/node=dtfs-worker'

# FUSE-only node DaemonSet (pulls ONLY dtfs-csi-fuse)
helm upgrade --install dtfs-csi src/dtfs/charts/dtfs-csi \
  -n dtfs-system --create-namespace \
  --set driver.mode=fuse \
  --set-string 'node.nodeSelector.dtfs\.io/node=dtfs-worker'

# Dual mode (separate csi-kernel and csi-fuse containers sharing one CSIDriver)
helm upgrade --install dtfs-csi src/dtfs/charts/dtfs-csi \
  -n dtfs-system --create-namespace \
  --set driver.mode=both \
  --set-string 'node.nodeSelector.dtfs\.io/node=dtfs-worker'
```

## Shared Host Mount Point & Per-Mountpoint Parameters

All PVCs belonging to the same StorageClass on a node share ONE host mount point (`<node.sharedMountRoot>/<driver>-<slug>-<hash>` mounted at `--root /volumes`) and ONE per-mount daemon (`dtfs-clientd` for kernel, FUSE v2 daemon for fuse), bind-mounting each PVC subdirectory into kubelet staging/publish paths. This enables whole-node content deduplication and shared RAM/disk caching across Pods on the same StorageClass.

Every StorageClass independently configures all six per-mountpoint knobs:

| Parameter | Alias | Description |
| --- | --- | --- |
| `cache_path` | `cache_dir` | Local host cache directory (e.g. `/data/dtfs-csi-cache/kernel-default`). |
| `cache_disk_bytes` | `disk_cache_bytes` | Local disk CAS cache capacity cap (e.g. `16Gi`, `16Mi`). |
| `cache_memory_bytes` | `cache_bytes` | Local RAM cache capacity cap (e.g. `2Gi`, `48Mi`); strictly lazy (no upfront pre-allocation). |
| `read_bps` / `write_bps` | `bandwidth_bps` | Network read/write rate limits (e.g. `80Mbps`, `10MB/s`, `10000000`). |
| `cpu_limit` | — | Per-mountpoint CPU quota enforced via Linux cgroup v2 `cpu.max` (e.g. `500m`, `2`). |
| `max_conn_pool` | — | Upper limit on reusable BOS/RPC connections per host mount point (e.g. `4`, `32`). |
| `exclusive` / `local_meta` | `dtfs.io/exclusive` | Kernel SC option (`exclusive: "true"`, `local_meta: "true"`): scopes volumes under `/volumes/sc-<mount_key>` with a dedicated single-writer exclusive lease (enabling kernel `dcache`, `getattr_local`, `nocaps`, `ovl_absent` overlayfs negative xattr cache, and batched metadata journal for DinD `overlay2` / Bazel / Cargo with zero overlay regression). Use `exclusive: "false"` for multi-node shared RWX access. |

Both `driver=kernel` and `driver=fuse` StorageClasses support `ReadWriteOnce`/`ReadWriteMany` (RW), `volumeMounts[].readOnly: true` and `ReadOnlyMany` (ROX, with atomic host-propagated `ro` bind mounts), second-level `VolumeSnapshot` + restore, and second-level CoW PVC cloning (`dataSource.kind: PersistentVolumeClaim`).

> **Note on `ReadOnlyMany` (ROX) Pods**: Per Kubernetes CSI/containerd semantics for shared-superblock bind mounts, Pods mounting a `ReadOnlyMany` PVC must set `spec.volumes[].persistentVolumeClaim.readOnly: true` (or `volumeMounts[].readOnly: true`) so containerd preserves the `ro` mount flag set by `dtfs-csi`.

## Testing

```bash
# Offline Helm lint & template isolation unit tests
helm lint src/dtfs/charts/dtfs-csi
python3 -m unittest -v src/dtfs/tests/csi/test_helm_chart.py

# Full 6-phase core CSI E2E suite on dtfs-worker (selective install, shared mount, 6 knobs, RW/RO/ROX/Snap/Clone)
python3 -u src/dtfs/tests/csi/e2e_node_daemonset_test.py

# Full 5-stage concurrent real-workload & DinD overlay2 stability E2E suite
# (3+ concurrent Bazel/DTFS/Codex Pods on FUSE & Kernel, DinD overlay2 vs ext4 A/B, Snap/Clone -> continue Bazel/Codex/DinD builds)
python3 -u src/dtfs/tests/csi/e2e_workload_stability_test.py
```
