# DTFS Client (`dtfs-client`) — Open-Source Kernel & FUSE v2 Client for High-Intensity CI, Bazel & 10B-Scale Workloads

> **Open-Source Client Repository (`dtfs-client`, `0.3.0-dev`)** · Contains the open-source DTFS Linux 6.8+ kernel client (`dtfs.ko`), FUSE v2/v1 userspace client (`dtfs-fuse`), Direct-S3/BOS data daemon (`dtfs-clientd`), CLI (`dtfs`), Kubernetes CSI v1.9 driver (`dtfs-csi`), Git mirror accelerator, and zero-copy local all-in-one server integration (`include/dtfs_local_server.h` + `kernel/dtfs_local_transport.h` + `artifacts/local-server-manifest.json`).

**DTFS** (**Distributed Turbo Filesystem**) is a high-performance distributed
filesystem built in **Rust** and **Linux C kernel modules** (Linux 6.8+),
engineered for build-intensive CI runners, large monorepos, Bazel workspaces,
and 10B-scale small-file workloads backed by S3-compatible object storage.

> [中文文档 / Chinese Overview](README.zh-CN.md) ·
> **[Multi-Pod FUSE v2 Write Stability Report (8h+ / 10.9M Files)](docs/multi-pod-fuse-stability-report.md)** ·
> [Getting Started](docs/getting-started.md) ·
> [Lazy `user.sha256` Bazel Optimization](docs/lazy-sha256-bazel-optimization.md) ·
> [Architecture](docs/architecture.md) ·
> [Configuration](docs/configuration.md)

---

## Mount a single-node S3 workspace

Build `dtfs-worker` from this public repository alone. It needs Linux FUSE and an S3 bucket with conditional PUT support. No private DTFS service, metadata daemon or local-server library is required. Use Rust 1.95, pkg-config, libfuse3 headers, fusermount3 and access to `/dev/fuse`.

```sh
cargo build --locked --release -p dtfs-fuse --bin dtfs-worker
worker="${CARGO_TARGET_DIR:-target}/release/dtfs-worker"
cfg="$HOME/.config/dtfs-worker/config.json"
umask 077
mkdir -p "$(dirname "$cfg")" "$HOME/workspace"
```

Save the following as `$cfg`, using your endpoint, region, bucket, a fresh dedicated prefix and an absolute credentials path. Have your secret manager provision a separate JSON file with `access_key` and `secret_key` strings. Own both files and set their permissions to `0600`.

```json
{
  "endpoint": "https://s3.example.org",
  "region": "us-east-1",
  "bucket": "my-workspace",
  "prefix": "work/user-one",
  "credentials_file": "/home/user/.config/dtfs-worker/credentials.json"
}
```

Initialize the prefix **once**, then mount in the foreground.

```sh
"$worker" init "$cfg"
"$worker" mount "$cfg" "$HOME/workspace"
```

Unmount from another terminal with `fusermount3 -u "$HOME/workspace"`. After the worker exits, run `"$worker" check "$cfg"` to verify the stored data. On restart, set `worker` and `cfg` again and run only the mount command.

This single-writer format has its own namespace and limits of 8,192 nodes including the root, 32,768 chunk references and an 8 MiB manifest. See the [worker guide](crates/fuse/WORKER.md) for TLS, addressing, permissions and recovery.

## Multi-Pod FUSE v2 Long-Run Write Stability Verification (`v0.2.1-rc1`)

DTFS `v0.2.1-rc1` passed an uninterrupted **8h 03m 20s (`29,000s`) multi-node,
multi-pod FUSE v2 stability soak** across **5 Linux 6.8 nodes / 8 concurrent
mounts** (3 multi-container Kubernetes Pods = 6 containers + 2 standalone host
mounts) backed by the `DTFSC003` 10B cold-metadata engine:

| Metric | Observed Result |
| --- | --- |
| **Duration & Scale** | **`8h 03m 20s`** uninterrupted · **5 nodes / 8 concurrent FUSE v2 mounts** (3 K8s Pods + 2 hosts) |
| **Small Files Created & Verified** | **`10,908,872`** created · **`6,231,346`** CRC-verified reads · **`1,556,313`** renames · **`1,364,244`** unlinks |
| **Cross-Pod `SharedCoherent` Consistency** | **`152,072`** cross-node verified checks (**`0`** errors) |
| **Errors & Pod Restarts** | **`0`** total POSIX/I/O/integrity errors · **`0`** Pod restarts · **`0`** checkpoint failures |
| **Zero-Lock Cold Point-Reads** | **`509,226,517`** point-reads (`250,142,764` `RawPageCache` hits · **`0`** object-storage fault misses) |
| **Steady Client RSS** | **`482.6–492.6 MiB`** on standalone mounts (`>2.63M` proactive dentry reclaims/node); **`688–1,173 MiB`** per Pod container |

See the full per-Pod metrics, server `DTFSC003` checkpoint telemetry, and
hardening breakdown in
**[docs/multi-pod-fuse-stability-report.md](docs/multi-pod-fuse-stability-report.md)**.

---

## Highlights

- **Native Linux 6.8+ Kernel Client (`dtfs.ko`) & Kernel Server (`dtfs_srv.ko`)**:
  Direct VFS-to-TCP data plane over the binary [DTF1](kernel/WIRE.md) wire
  protocol—zero FUSE hops on the hot path, with kernel page-cache writeback,
  batched RPCs (`READ_BATCH`, `WRITE_BATCH`, `META_BATCH`, `LOOKUP_BATCH`),
  local-disk read caching, and hot mount prefetch.
- **Lazy `user.sha256` Extended Attribute for Bazel Startup Acceleration**:
  Eliminates redundant full-file reads and JVM SHA-256 hashing during Bazel cold
  starts (`--digest_function=SHA256 --unix_digest_hash_attribute_name=user.sha256`).
  Digests are computed **on demand** (never eagerly on write), persisted across
  remounts, and invalidated authoritatively by the server before any mutation
  acknowledgement—cutting cold-start read traffic by **97.3%** and beating even
  cold local NVMe `ext4` by up to **1.495x** on an 83,680-file Bazel workspace.
- **Client-Direct Object Storage Bypass (`dtfs-clientd`) & 10B Cold-Metadata Pure-Metadata Server**:
  Splits data-plane I/O directly to S3-compatible multi-bucket object storage
  with zero-copy flush pools, fused pack hashing, client-side SHA-256
  deduplication, CAS write admission, and a 10B-inode tiered cold-metadata
  server (`DTFSC003`, 2-tier COW `InodeMap` + `ColdPageDirectory`, binary
  `DTFSPG02`/`DTFSLZ02` V2 zero-lock single-inode point-read `RawPageCache`,
  sharded `DTFSPR01` pack-ref blobs, lock-free `CoherenceHub`, sub-10ms
  checkpoint locks, and bounded chunked zombie reaping).
- **High-Performance Userspace FUSE v2 (`dtfs-fuse`)**:
  Linux 6.x userspace FUSE v2 client with `/dev/fuse` `io_uring` transport,
  `splice` zero-copy, embedded Direct-S3/BOS data plane, adaptive coherence
  streaming with recall flush, inline sync fast-paths, `KILLPRIV_V2`,
  zero-JSON gRPC metadata, and proactive kernel dentry eviction
  (`DTFS_FUSE_MAX_PINNED_INODES`) for long-running memory stability—requiring
  no kernel headers or `.ko` module loading while keeping v1 fallback profiles
  (`compatible`, `isolated-cache`, `isolated-writeback`).
- **Unified Standard S3 Gateway (`dtfs-s3`)**:
  S3-compatible gateway backed by the same DTFS namespace and Direct-S3 data
  plane with cross-client coherence across Kernel, FUSE v2, and S3 clients,
  multi-cloud SDK compatibility, and hardened >=20 GiB multipart transfers.
- **S3 / Multi-Bucket Checkpoints, CoW Clones & Lock-Free Data GC**:
  Segmented compressed checkpoints, content-addressed deduplication, copy-on-write
  directory clones (`FICLONE` / RPC `clone`), durable snapshots, lock-free
  two-phase data GC with parallel multi-bucket list/delete, and hardened
  post-restart `ESTALE` / OOM resilience across server and kernel layers.
- **Kubernetes CSI Driver, Operator & Selective Helm Chart (`dtfs-csi`, `dtfs-csi-operator`, `charts/dtfs-csi`)**:
  CSI v1.9 implementation with selective `kernel` / `fuse` / `both` DaemonSet
  installation, node-wide shared host mounts, per-StorageClass cache/rate/cgroup
  v2 CPU limits, volume cloning, snapshots, `VOLUME_MOUNT_GROUP` with O(1) root
  `fsGroup` enforcement, and declarative manifest rendering/supervision.
- **Git Mirror Accelerator (`dtfs-gitcached`, `dtfs-git`, `dtfs-git-worktree`)**:
  Node-local bare mirror daemon with `insteadOf` interception and fast worktree
  provisioning.
- **Self-Contained Bazel 9.3.2 Build**:
  Pure Starlark Bazel module extensions pin the Rust `1.95.0` toolchain and all
  `Cargo.lock` dependencies with SHA-256 verification and full support for
  `--downloader_config` mirror rewrites.

---

## Kernel Client (`dtfs.ko`) vs. FUSE Client (`dtfs-fuse`)

DTFS maintains both a **Kernel client (`dtfs.ko`)** and a **FUSE client (`dtfs-fuse`)** as a **complementary dual-track access layer** rather than mutual replacements:

- **Kernel Client (`dtfs.ko`) — Maximum Application Compatibility & Peak Performance**
  - Built for high-intensity production workloads and specialized kernel VFS semantics: runs directly inside Linux VFS over the binary DTF1 TCP protocol with zero FUSE userspace copies or context switches on the hot path.
  - Supports `--report-fstype ext4` (as well as `xfs`/`btrfs`) to present a native `ext4` `statfs` `SUPER_MAGIC` and stable `f_fsid`, along with VFS primitives including `O_TMPFILE`, `RENAME_WHITEOUT` / `RENAME_EXCHANGE`, `trusted.overlay.*` negative probe caching, and 64-bit `FILEID_INO64_GEN` file handles—reliably supporting **Docker `overlay2` / `overlayfs`**, high-concurrency CI/CD runners, and large Bazel monorepos.
- **FUSE Client (`dtfs-fuse` v2 / v1) — Broadest Client OS Compatibility & Zero-Kernel-Build Access**
  - Built for heterogeneous environments and general-purpose to high-throughput userspace workloads: runs purely in userspace on standard `/dev/fuse` (v2 adds Linux 6.x `io_uring` `/dev/fuse` transport, `splice` zero-copy, embedded Direct-S3/BOS bypass, and adaptive coherence streaming; v1 retains `libfuse3` compatibility).
  - **Requires no kernel rebuilds, no matching `linux-headers`, and no `.ko` module loading**, offering out-of-the-box compatibility across Linux distributions, kernel versions, and unprivileged or restricted nodes.

### Feature & Scenario Comparison

| Dimension | Kernel Client (`dtfs.ko`) | FUSE Client (`dtfs-fuse`) |
| --- | --- | --- |
| **Core Positioning** | **Maximum application compatibility + peak performance** (production workhorse & specialized workloads) | **Broadest client OS compatibility + universal entry point** (general workloads & zero-kernel-build access) |
| **Compatibility Focus** | **Application / workload layer**: aligns tightly with Linux VFS and local filesystem semantics for frameworks and container runtimes | **Client OS layer**: decoupled from kernel ABI and headers; drop-in deployment across distros and kernel versions |
| **Filesystem Masquerading & Special Workloads** | Supports `--report-fstype ext4\|xfs\|btrfs` (`statfs` type & `f_fsid`), `O_TMPFILE`, `RENAME_WHITEOUT`/`RENAME_EXCHANGE`, `trusted.overlay.*` negative cache, and 64-bit `export_ops` handles; runs **Docker `overlay2` / `overlayfs`** and `dpkg`/`apt` unpacking | Standard POSIX file/directory I/O; does not provide kernel-level `ext4` masquerading or deep `overlayfs` upper/lower integration; not recommended for Docker `overlay2` |
| **Data Plane & Transport** | Native VFS → kernel page cache → binary DTF1 over TCP (`dtfs-server` / `dtfs-clientd` Direct-S3 / `dtfs_srv.ko`), zero FUSE userspace copies on the hot path | VFS → `/dev/fuse` (`io_uring` + `splice` in v2, or `libfuse3` in v1) → userspace `dtfs-fuse` → gRPC metadata + embedded Direct-S3/BOS or HTTP data |
| **Performance & Acceleration** | **Peak performance**: kernel page-cache writeback, fresh-inode zero-RMW, batched RPCs (`READ_BATCH` / `WRITE_BATCH` / `META_BATCH` / `LOOKUP_BATCH`), local-disk read cache, `MOUNT_PREFETCH`, and lazy `user.sha256` xattr for Bazel cold starts | **High userspace throughput (v2) & broad fallback (v1)**: v2 brings `/dev/fuse` `io_uring`, `splice`, Direct-S3/BOS bypass, inline sync fast-paths, and adaptive coherence; v1 offers `compatible`, `isolated-cache`, and `isolated-writeback` profiles |
| **Client OS & Kernel Dependencies** | Coupled to kernel ABI: requires Linux 6.8+, matching `linux-headers` and compiler, and host privilege (`insmod`) to load `.ko` modules | Minimal OS dependency: standard `libfuse3` runtime and userspace binary only—**no kernel rebuild, no `linux-headers`, no module loading** |
| **Operations & Delivery** | Built and maintained per host kernel (`kbuild` / `vermagic`); ideal for managed cluster fleets | Single userspace binary; crashes cannot affect the host kernel; ideal for fast rollout across diverse environments |
| **Typical Use Cases** | High-concurrency CI/CD runners (e.g., GitLab Runner); large Monorepo / Bazel workspaces; Docker `overlay2` / container image builds; high-performance Kubernetes CSI volumes | Low-load file access, config/artifact reads, and daily sharing; heterogeneous client OSes, older/custom kernels, or nodes where loading `.ko` modules is prohibited; quick onboarding, dev/test, and fallback when kernel modules are unavailable |

### Selection Guidelines

1. **Choose the Kernel Client (`dtfs.ko`) when**:
   - Host kernels are controlled (Linux 6.8+ with module loading permitted);
   - Workloads require **Docker `overlay2` / `overlayfs`** or `--report-fstype ext4` for upstream filesystem-type checks;
   - Production or CI workloads demand peak IOPS, low latency, high metadata throughput, or lazy `user.sha256` Bazel cold-start acceleration.
2. **Choose the FUSE Client (`dtfs-fuse`) when**:
   - Client OSes or kernel versions are heterogeneous, or the environment restricts compiling/loading kernel modules;
   - Workloads are low-to-medium general POSIX I/O where zero kernel coupling and simple deployment matter most;
   - You need a standard userspace fallback whenever `dtfs.ko` is unavailable.

---

## Lazy `user.sha256` Bazel Cold-Start Performance

Measured on Linux 6.8 (`16 vCPU / 64 GiB`, Bazel `9.3.2`) with cold mounts
(`umount` + fresh `dtfs mount` / `drop_caches=3`) and clean `--output_base` on
OpenAI `codex` (`rust-v0.171.0`) at `1x` (`10,460` files / `106.7 MB`) and `8x`
(`83,680` files / `853.8 MB`) scale:

| Scale | Configuration | Cold Start `p50` | Bazel JVM CPU `p50` | Page Reads | Network RX |
| --- | --- | ---: | ---: | ---: | ---: |
| `1x` (10,460 files) | DTFS without `user.sha256` | `2,460.8 ms` | `19,260 ms` | `25,567` | `109.98 MB` |
| `1x` (10,460 files) | DTFS `lazy_seed` (1st cold miss) | `2,585.0 ms` | `18,990 ms` | `32,645` | `110.67 MB` |
| `1x` (10,460 files) | **DTFS with `user.sha256`** | **`2,354.4 ms`** | **`18,340 ms`** | **`9`** | **`2.93 MB`** |
| `8x` (83,680 files) | DTFS without `user.sha256` | `6,738.6 ms` | `42,970 ms` | `204,473` | `879.87 MB` |
| `8x` (83,680 files) | Local NVMe `ext4` (cold cache) | `7,463.9 ms` | `41,020 ms` | — | — |
| `8x` (83,680 files) | **DTFS with `user.sha256`** | **`5,352.4 ms`** | **`39,120 ms`** | **`9`** | **`23.50 MB`** |

Read the complete design, consistency protocol, and full benchmark tables in
[docs/lazy-sha256-bazel-optimization.md](docs/lazy-sha256-bazel-optimization.md).

---

---

## Local Single-Node All-in-One Mode (`libdtfs_local_server.so` & `dtfs_srv_local.ko`)

In addition to connecting to a remote DTFS metadata cluster, `dtfs-client` v0.3.0
supports zero-network single-node all-in-one mounts powered by prebuilt,
fully-stripped local-only server artifacts (metadata verified in
[artifacts/local-server-manifest.json](artifacts/local-server-manifest.json)):

- **Userspace FUSE v2 Zero-Copy FFI (`include/dtfs_local_server.h`)**:
  `dtfs-fuse` and `dtfs-clientd` load `libdtfs_local_server.so` in-process via
  the versioned `dtfs_local_*` C-ABI (`DTFS_LOCAL_ABI_VERSION = 0x00030000`),
  eliminating loopback TCP/HTTP2/gRPC serialization while retaining full local
  NVMe caching, 10B cold metadata, CoW clones, snapshots, and multi-bucket
  S3/BOS direct storage.
- **In-Kernel Zero-Copy Local Transport (`kernel/dtfs_local_transport.h`)**:
  `dtfs.ko` mounted with `-o transport=local` discovers the sole GPL symbol
  `dtfs_local_transport_ops_v1` exported by `dtfs_srv_local.ko`
  (`DTFS_LOCAL_TRANSPORT_ABI_V1 = 0x00030001`) and passes `struct page **`
  arrays directly in kernel space with zero loopback socket copies and zero
  listening TCP ports.

## Repository Layout

| Path | Description |
| --- | --- |
| `crates/proto-types` | Lightweight wire protocol types, routing helpers, and bandwidth limiter shared with servers |
| `crates/client` | Rust client library (HTTP RPC, gRPC metadata, batching, retry, local disk cache, peer reads) |
| `crates/clientd` | `dtfs-clientd` node-local Client-Direct S3/BOS bypass data-plane daemon (zero-copy flush pool, dedup, spill cache) |
| `crates/fuse` | Userspace FUSE v2 (Linux 6.x `io_uring`/Direct-S3/adaptive coherence) and FUSE3 v1 client |
| `crates/cli` | `dtfs` CLI for mounting (kernel/FUSE/local-server), `du`/`df`, clone, snapshots, uploads, and admin ops |
| `crates/csi` | Kubernetes CSI v1.9 driver (`csi.dtfs.io`) with selective kernel/fuse modes and node-wide shared mounts |
| `crates/gitcache` | `dtfs-gitcached` & `dtfs-git` local Git mirror accelerator |
| `crates/gitworktree` | `dtfs-git-worktree` fast worktree provisioning utility |
| `kernel/` | Native Linux 6.8+ client kernel module (`dtfs.ko`), `dtf1_proto.h`, and `dtfs_local_transport.h` |
| `include/` | Frozen zero-copy C-ABI header (`include/dtfs_local_server.h`) for `libdtfs_local_server.so` |
| `proto/` | Shared gRPC protobuf definitions (`proto/fuse/v1/fuse.proto`) |
| `charts/dtfs-csi/` | Sanitized Helm chart for selective `kernel` / `fuse` / `both` CSI DaemonSet deployment |
| `artifacts/` | Release manifest (`local-server-manifest.json`) for stripped local all-in-one server artifacts |
| `bazel/` | Pure Starlark Bazel build rules (`rust_toolchain.bzl`, `cargo_vendor.bzl`, `cargo.bzl`, `kernel.bzl`) |
| `docs/` | Multi-pod FUSE stability report, user guide, lazy SHA-256 Bazel optimization deep dive, architecture, and configuration reference |

---

## Quick Start (Build `dtfs-client`)

### Prerequisites (Ubuntu 24.04 / Linux x86_64)

```bash
sudo apt-get update && sudo apt-get install -y \
  pkg-config libfuse3-dev libssl-dev \
  gcc-13 make python3 linux-headers-$(uname -r)
```

### Build with Cargo + Kbuild

```bash
# Check / build all open-source client crates
cargo check --workspace
cargo build --release --workspace

# Build native Linux 6.8+ client kernel module (static compilation only)
make -C kernel
make -C kernel clean
```

### Build with Bazel 9.3.2

```bash
# Build all client binaries and dtfs.ko
bazel build //...

# Userspace client binaries only (no kernel headers required)
bazel build //:dtfs-clientd //:dtfs //:dtfs-csi //:dtfs-gitcached //:dtfs-git //:dtfs-git-worktree

# Linux 6.8+ client kernel module (static compilation only; never loads modules)
bazel build //:dtfs-kernel
```

### Mirror / Offline Downloads (`--downloader_config`)

All external Bazel fetches (`static.rust-lang.org` and `crates.io`) honor
Bazel's standard `--downloader_config`. Place custom rewrite rules in a local,
gitignored `.bazelrc.local` file without modifying any repository files; see
[bazel/README.md](bazel/README.md).

---

## Governance & License

See [AGENTS.md](AGENTS.md) for the DTFS branching, three-repository boundary,
strip/zero-leak, and zero-waiver release certification contract.

Userspace crates and build tooling are licensed under the
[Apache License 2.0](LICENSE). The Linux kernel client module under `kernel/`
is licensed under `GPL-2.0-only` as declared by its `SPDX-License-Identifier`
headers.
