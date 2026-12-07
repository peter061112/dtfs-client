# Getting Started with DTFS

This guide walks through building DTFS with Bazel, running `dtfs-server`,
mounting a filesystem with either the native Linux 6.8+ kernel client or FUSE3,
and enabling lazy `user.sha256` acceleration for Bazel workspaces.

---

## 1. Prerequisites

### Userspace Build (Linux x86_64)

- **Bazel `9.3.2`** (or [Bazelisk](https://github.com/bazelbuild/bazelisk),
  which automatically honors `.bazelversion`)
- Host system libraries & tools:
  - `pkg-config`
  - `libfuse3-dev` (`fuse3 >= 3.0`)
  - `libzstd-dev`
  - `libssl-dev`
  - `gcc` (or `gcc-13`), `python3`

### Kernel Module Build (Optional, Linux 6.8+)

- `linux-headers-$(uname -r)` (complete kbuild tree with `Makefile`, `.config`,
  and `Module.symvers`)
- `gcc-13` (or the compiler matching your kernel's `CONFIG_CC_VERSION_TEXT`),
  `make`, `kmod` (`modinfo`)

On Ubuntu 24.04:

```bash
sudo apt-get update && sudo apt-get install -y \
  pkg-config libfuse3-dev libzstd-dev libssl-dev \
  gcc-13 make kmod python3 "linux-headers-$(uname -r)"
```

---

## 2. Building & Testing with Bazel

DTFS uses pure Starlark Bazel module extensions (`MODULE.bazel`) that fetch the
pinned Rust `1.95.0` toolchain from `static.rust-lang.org` and all locked crates
from `crates.io` with SHA-256 verification.

```bash
# Build all targets (userspace binaries, kernel modules, benchmarks)
bazel build //...

# Run C and Rust unit tests
bazel test //...
```

Build outputs are placed under `bazel-bin/`:

| Target | Output | Purpose |
| --- | --- | --- |
| `//:dtfs-server` | `bazel-bin/dtfs-server` | DTFS metadata/data server & HTTP/gRPC/DTF1 gateway |
| `//:dtfs` | `bazel-bin/dtfs` | CLI (mount, `du`, `df`, clone, snapshots, upload/download) |
| `//:dtfs-csi` | `bazel-bin/dtfs-csi` | Kubernetes CSI v1.9 driver |
| `//:dtfs-csi-operator` | `bazel-bin/dtfs-csi-operator` | CSI stack manifest renderer & process supervisor |
| `//:dtfs-gitcached` | `bazel-bin/dtfs-gitcached` | Local Git bare-mirror accelerator daemon |
| `//:dtfs-git` | `bazel-bin/dtfs-git` | Git cache CLI companion |
| `//:dtfs-git-worktree` | `bazel-bin/dtfs-git-worktree` | Fast Git worktree utility |
| `//:dtfs-kep-exporter` | `bazel-bin/dtfs-kep-exporter` | Kernel export persistence (`KEP`) exporter |
| `//:dtfs-kernel` | `bazel-bin/dtfs-kernel.ko` | Native Linux 6.8+ client kernel module (`dtfs.ko`) |
| `//:dtfs-srv-kernel` | `bazel-bin/dtfs-srv-kernel.ko` | Native Linux 6.8+ kernel server module (`dtfs_srv.ko`) |

### Using a Local Mirror Rewrite (`--downloader_config`)

If you build behind a corporate mirror or air-gapped registry, create a local
(gitignored) `.bazelrc.local` and downloader config without modifying any
committed files:

```text
# /path/to/local-downloader.cfg
rewrite static.rust-lang.org/(.*) https://your-mirror.internal/rust-static/$1
rewrite crates.io/(.*) https://your-mirror.internal/cargo/$1
allow your-mirror.internal
block *
```

```bash
bazel build --downloader_config=/path/to/local-downloader.cfg //...
```

---

## 3. Running `dtfs-server`

### Option A: Quick Local Test Server (No S3 Required)

```bash
mkdir -p /tmp/dtfs-demo/cache /tmp/dtfs-demo/backend
cat > /tmp/dtfs-demo/server.json <<'EOF'
{
  "listen": "127.0.0.1:7900",
  "health_listen": "127.0.0.1:7901",
  "native_listen": "127.0.0.1:7922",
  "cache_dir": "/tmp/dtfs-demo/cache",
  "local_backend": "/tmp/dtfs-demo/backend",
  "s3": null,
  "web_dir": null,
  "production": false,
  "users": [
    {
      "username": "dev",
      "password_env": "DTFS_DEV_PASSWORD",
      "token_env": "DTFS_DEV_TOKEN",
      "s3_secret_env": "DTFS_DEV_S3_SECRET",
      "uid": 1000,
      "gid": 1000,
      "test_only": false
    }
  ],
  "workers": 4,
  "native_workers": 4
}
EOF

export DTFS_DEV_PASSWORD="change-me-password"
export DTFS_DEV_TOKEN="change-me-token"
export DTFS_DEV_S3_SECRET="change-me-s3-secret"

./bazel-bin/dtfs-server /tmp/dtfs-demo/server.json
```

Verify readiness and metrics:

```bash
curl -fsS http://127.0.0.1:7901/healthz
curl -fsS http://127.0.0.1:7900/metrics | head -n 20
```

### Option B: S3 or Multi-Bucket S3 Persistence

Copy `config/server.example.json` (single bucket) or
`config/server.multi-bucket.example.json` (multi-bucket sharded layout), set
your endpoint/buckets/prefix, and inject `DTFS_S3_ACCESS_KEY` and
`DTFS_S3_SECRET_KEY` via environment variables. See
[docs/configuration.md](configuration.md) for all tuning knobs.

---

## 4. Mounting a DTFS Workspace

Store the bearer token in a mode-`0600` file (credentials are never passed on
the command line):

```bash
printf '%s' "$DTFS_DEV_TOKEN" > /tmp/dtfs-demo/token
chmod 0600 /tmp/dtfs-demo/token
mkdir -p /tmp/dtfs-demo/mnt
```

### Mounting via FUSE3 (Userspace)

```bash
./bazel-bin/dtfs mount /tmp/dtfs-demo/mnt \
  --driver fuse \
  --endpoint http://127.0.0.1:7900 \
  --token-file /tmp/dtfs-demo/token \
  --cache-profile isolated-cache
```

For single-writer CI workspaces requiring buffered writeback:

```bash
./bazel-bin/dtfs mount /tmp/dtfs-demo/mnt \
  --driver fuse \
  --endpoint http://127.0.0.1:7900 \
  --token-file /tmp/dtfs-demo/token \
  --cache-profile isolated-writeback
```

### Mounting via Native Kernel Module (`dtfs.ko`)

On a dedicated Linux 6.8+ host with matching kernel headers:

```bash
# Load the statically built module (with lazy user.sha256 enabled by default)
sudo insmod ./bazel-bin/dtfs-kernel.ko digest_xattr=1 digest_xattr_name=user.sha256

# Mount using the native DTF1 TCP listener
sudo ./bazel-bin/dtfs mount /mnt/dtfs \
  --driver kernel \
  --endpoint http://127.0.0.1:7900 \
  --kernel-server 127.0.0.1:7922 \
  --token-file /tmp/dtfs-demo/token
```

To unmount cleanly:

```bash
sudo umount /mnt/dtfs
sudo rmmod dtfs
```

---

## 5. Common CLI Operations

```bash
# Inspect directory usage and filesystem capacity
./bazel-bin/dtfs du / --endpoint http://127.0.0.1:7900 --token-file /tmp/dtfs-demo/token
./bazel-bin/dtfs df --endpoint http://127.0.0.1:7900 --token-file /tmp/dtfs-demo/token

# CoW clone a workspace directory
./bazel-bin/dtfs clone /workspaces/base /workspaces/job-42 \
  --endpoint http://127.0.0.1:7900 --token-file /tmp/dtfs-demo/token

# Create and list durable snapshots
./bazel-bin/dtfs snapshot create /workspaces/base snap-001 \
  --endpoint http://127.0.0.1:7900 --token-file /tmp/dtfs-demo/token
./bazel-bin/dtfs snapshot list \
  --endpoint http://127.0.0.1:7900 --token-file /tmp/dtfs-demo/token
```

---

## 6. Enabling Lazy `user.sha256` for Bazel Builds

In any Bazel repository located on a DTFS mount, add to `.bazelrc`:

```text
startup --digest_function=SHA256
startup --unix_digest_hash_attribute_name=user.sha256
```

Run your Bazel build normally (`bazel build //...`). On the first cold build,
DTFS lazily computes `user.sha256` for queried source files and stores the
32-byte digests server-side. Every subsequent cold build or fresh mount reads
the 32-byte digests directly from metadata without transferring file contents.

See [docs/lazy-sha256-bazel-optimization.md](lazy-sha256-bazel-optimization.md)
for tuning parameters, `/proc` metrics, and full benchmark results.
