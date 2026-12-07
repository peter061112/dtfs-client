# DTFS Linux Kernel Client Module (`dtfs.ko`)

This directory contains the open-source Linux 6.8+ kernel client module for DTFS:

- **`dtfs.ko`** (`kernel/dtfs.c`, `kernel/dtfs.h`, `kernel/dtf1_proto.h`, `kernel/dtfs_cache_disk.h`, `kernel/dtfs_local_transport.h`):
  Native VFS client filesystem speaking the [DTF1](WIRE.md) binary wire
  protocol over TCP (remote cluster mode) or via the zero-copy in-kernel local
  transport ABI (`-o transport=local`, discovering `dtfs_local_transport_ops_v1`
  exported by the prebuilt stripped `dtfs_srv_local.ko` local server artifact).
  Includes kernel page-cache writeback buffering, bounded local-disk read cache,
  hot mount prefetch, and lazy on-demand `user.sha256` digest xattr generation
  for Bazel acceleration.

## Building

Requires Linux 6.8+ kernel headers (`linux-headers-$(uname -r)`) and GCC 13+:

```bash
# Via Bazel (recommended):
bazel build //:dtfs-kernel

# Or directly via kbuild:
make -C kernel
make -C kernel clean

# Or via static build wrapper (emits build-receipt.json, never loads modules):
bash kernel/build.sh
```

## Key Module Parameters (`dtfs.ko`)

| Parameter | Default | Description |
| --- | --- | --- |
| `digest_xattr` | `1` | Enable lazy `user.sha256` digest xattr support (`0` disables) |
| `digest_xattr_name` | `user.sha256` | Extended attribute name queried by Bazel (`--unix_digest_hash_attribute_name`) |
| `digest_xattr_max_bytes` | `2147483648` (2 GiB) | Max file size eligible for lazy SHA-256 generation; larger files return `ENODATA` |
| `digest_xattr_workers` | `2` | Bounded worker concurrency for lazy digest computation |
| `digest_xattr_eager` | `0` | Opt-in background eager hashing (`0` = pure on-demand lazy mode, recommended) |
| `digest_wait_ms` | `5000` | Upper wait bound for synchronous lazy `getxattr` before returning `ENODATA` fallback |

See [../docs/lazy-sha256-bazel-optimization.md](../docs/lazy-sha256-bazel-optimization.md)
for full details on the lazy SHA-256 design, consistency guarantees, and Bazel
cold-start benchmarks.
