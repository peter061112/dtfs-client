# DTFS Architecture

DTFS separates metadata authority, high-throughput native data transport, and
durable object-storage persistence so ephemeral build workloads get near-local
POSIX latency with shared S3 durability.

```mermaid
flowchart LR
    subgraph Clients["Client Nodes"]
        K["Linux Kernel Client (dtfs.ko)<br/>VFS + Page Cache + Lazy user.sha256"]
        F["FUSE3 Daemon (dtfs-fuse)<br/>isolated-cache / writeback"]
        CLI["dtfs CLI / Web UI"]
        CSI["Kubernetes CSI (dtfs-csi)"]
    end

    subgraph Server["DTFS Server Tier"]
        SRV["dtfs-server (Rust)<br/>HTTP JSON RPC / gRPC / DTF1"]
        KSRV["dtfs_srv.ko (Linux Kernel)<br/>In-Kernel FS Core + DTF1 Data Plane"]
        CACHE["Local NVMe Staging & Read Cache"]
    end

    subgraph Storage["Durable Persistence"]
        S3["S3 / Multi-Bucket Object Storage<br/>Segmented Checkpoints + Chunks + Snapshots"]
    end

    K -- "DTF1 Binary TCP" --> SRV
    K -- "DTF1 Binary TCP" --> KSRV
    F -- "gRPC Meta + Raw HTTP Data" --> SRV
    CLI -- "HTTP JSON RPC" --> SRV
    CSI -- "Mounts & Volume RPC" --> K
    CSI -- "Volume / Snapshot RPC" --> SRV
    SRV --> CACHE
    KSRV --> CACHE
    SRV --> S3
    KSRV -. "KEP Exporter" .-> S3
```

---

## Core Components

### 1. Filesystem Core (`crates/core`)

- **In-memory CoW inode & directory tree** (`tree_cow.rs`, `fs.rs`): Copy-on-write
  snapshots and directory clones without duplicating immutable chunks.
- **Content-addressed chunk & pack storage** (`storage.rs`, `dedup.rs`,
  `checkpoint_segments.rs`): Supports packed overwrites, segmented parallel
  checkpoint uploads, zstd/lz4 compression, and background live-set GC (`gc.rs`).
- **Multi-bucket S3 layout** (`bos/layout.rs`, `bos/route.rs`): Consistent shard
  routing across one `metadata-data` bucket and `N` `data` buckets to scale
  aggregate S3 bandwidth.
- **Admission control & bandwidth pacing** (`budget.rs`, `bw.rs`): Three-tier
  write backpressure (memory budget, in-flight `pending_bytes`, dirty age
  warn/reject) and host aggregate bandwidth capping with control-plane
  exemptions.
- **Hotness tracking & prefetch** (`hot.rs`): Tracks recent directory/file reads
  so fresh mounts prefetch hot directory structure and metadata up front.
- **Lazy `user.sha256` digest support** (`fs.rs`, `model.rs`): On-demand SHA-256
  computation with `ctime`-preserving persistence and server-authoritative drop
  on every mutation.

### 2. Server Tier (`crates/server` & `kernel/srv`)

- **`dtfs-server` (Rust)**:
  - HTTP/1.1 JSON RPC (`/api/v1/rpc`), resumable uploads, streaming downloads,
    Prometheus `/metrics`, `/healthz`, `/openapi.json`, `/usage.md`, and static
    React Web UI hosting.
  - gRPC metadata plane (`proto/fuse/v1/fuse.proto`) for FUSE clients.
  - Native DTF1 binary TCP listener (`native.rs`, `dtf1_batch`, `dtf1_meta`) for
    the Linux kernel client.
- **`dtfs_srv.ko` (Linux 6.8+ Kernel Server)**:
  - Moves the DTF1 hot path and in-memory filesystem core directly into kernel
    threads for maximum IOPS and lowest tail latency, paired with
    `dtfs-kep-exporter` for S3 checkpoint export.

### 3. Client Tier (`kernel/dtfs.c`, `crates/fuse`, `crates/client`, `crates/cli`)

- **`dtfs.ko` (Native Kernel Client)**:
  - Implements Linux VFS superblock/inode/file/address-space/xattr operations
    directly over DTF1 TCP connections.
  - Supports exclusive-claim metadata journaling, bounded local-disk read cache,
    sparse-hole extent tracking, mount prefetch (`MOUNT_PREFETCH`), and lazy
    `user.sha256` digest generation with optimistic generation validation
    (`DTFS_CAP_DIGEST_VER`).
- **`dtfs-fuse` (FUSE3 Client)**:
  - Userspace `libfuse3` mount with metadata caching, writeback queue, and
    local-first snapshot overlays.

### 4. Kubernetes CSI & Auxiliary Accelerators

- **`dtfs-csi` & `dtfs-csi-operator`**: CSI v1.9 driver (`csi.dtfs.io`) with
  `CreateVolume`, `DeleteVolume`, `CreateSnapshot`, `DeleteSnapshot`, volume
  cloning, expansion, and a patched `third_party/h2` UDS guard for kubelet
  `grpc-go` compatibility.
- **`dtfs-gitcached`, `dtfs-git`, `dtfs-git-worktree`**: Node-local Git bare
  mirror cache with fail-closed `insteadOf` URL rewriting and fast worktree
  creation.
- **`bpf/`**: Optional bounded eBPF syscall tracepoint observer and Prometheus
  exporter.
