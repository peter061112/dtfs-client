# DTFS Lazy `user.sha256` Extended Attribute Optimization for Bazel

This document explains how DTFS accelerates Bazel cold starts and eliminates
frequent, redundant SHA-256 recomputations using an **on-demand lazy
`user.sha256` extended attribute**, while maintaining strict build correctness
under concurrent writes and multi-client mounts.

---

## 1. The Problem: Why Bazel Cold Starts Spend Seconds Re-Hashing Sources

Every time Bazel starts with a cold `--output_base` (ephemeral CI runners,
fresh container workspaces, new git worktrees, or remote-cache-backed builds),
Skyframe's `ArtifactFunction.createSourceValue()` must obtain a cryptographic
digest for every source file referenced by the build graph.

Without filesystem-assisted digests:

1. Bazel opens every source file (`10k–100k+` files in a modern monorepo).
2. On a network/distributed filesystem, every cold open triggers page-cache
   misses and RPC round trips to stream the entire source tree over the network.
3. The Bazel JVM copies all file bytes into userspace and hashes them on CPU.
4. Even when the remote build cache (Buildbarn / Remote Execution) hits 100%,
   every single CI job pays this full-tree read + SHA-256 tax again.

Bazel provides a built-in fast path via two startup flags:

```text
startup --digest_function=SHA256
startup --unix_digest_hash_attribute_name=user.sha256
```

When `--unix_digest_hash_attribute_name` is configured, Bazel issues
`getxattr(path, "user.sha256")` **before** opening or reading the file:

- **Hit**: Bazel accepts the returned **raw 32-byte binary SHA-256 digest**
  directly—zero `open()`/`read()` data transfer and zero JVM hashing.
- **Miss (`ENODATA` / `EOPNOTSUPP`)**: Bazel transparently falls back to reading
  the file and computing SHA-256 in the JVM.

> **Critical correctness constraint**: Bazel trusts the raw 32 bytes returned by
> `getxattr` without re-reading the file or verifying length/hex encoding. Any
> stale digest returned after a file mutation will silently poison the Skyframe
> action cache and produce wrong build outputs.

---

## 2. Why Lazy (On-Demand) Instead of Eager Hashing?

A naive filesystem implementation computes SHA-256 eagerly on every `write()` /
`close()` / writeback flush. In CI build workspaces, eager hashing creates
severe wasted CPU and I/O:

- Compilers and linkers continuously create, rewrite, and delete temporary
  files (`.o`, `.d`, `.rmeta`, `.tmp`, lockfiles, build logs) that Bazel never
  hashes via `getxattr`.
- Multi-gigabyte artifacts (datasets, container layers, core dumps) can peg CPU
  cores and starve foreground build latency if hashed unconditionally.

DTFS therefore adopts **pure on-demand lazy generation by default**
(`digest_xattr_eager=0`):

- **Zero background hashing on write**: Writing or flushing files never triggers
  SHA-256 computation (`digest_xattr_eager_sets == 0`).
- **Compute once on first `getxattr("user.sha256")`**: Only files actually
  queried by Bazel (or `getfattr`) are hashed, and the 32-byte digest is stored
  on the server so every subsequent mount, CI job, or peer reads it in a single
  metadata lookup without touching file contents.
- **Bounded size cap & bounded latency**: Files larger than
  `digest_xattr_max_bytes` (default **2 GiB**) or computations exceeding
  `digest_wait_ms` fail open with `ENODATA`, letting Bazel stream-hash them
  safely without ever fabricating a digest or stalling the kernel.

---

## 3. End-to-End Architecture & Lifecycle

```mermaid
flowchart TD
    A["Bazel Skyframe: getxattr(path, 'user.sha256')"] --> B{"digest_xattr enabled &<br/>regular file & size <= 2 GiB?"}
    B -- No --> F["Return ENODATA<br/>(oversize negative cache 5s)<br/>Bazel falls back to full read"]
    B -- Yes --> C{"Exclusive mount:<br/>local (epoch, write_gen, size, mtime) cache hit?"}
    C -- Hit --> R["Return cached 32-byte raw SHA-256<br/>(0 RPCs, 0 page reads)"]
    C -- Miss --> D["Query server xattr store"]
    D -- Hit --> S["Populate local cache &<br/>return 32-byte raw SHA-256<br/>(0 data page reads!)"]
    D -- "Miss (ENODATA)" --> E["Acquire per-inode digest_lock<br/>Re-check cache & server"]
    E --> G["Bounded SHA-256 compute (kernel crypto sha256)<br/>Exclusive: reuse page cache<br/>Shared: batched 16-page DTF1 READ_BATCH from server"]
    G --> H{"Re-validate generation / size / mtime<br/>+ settledness (no concurrent write)?"}
    H -- "Changed / timeout" --> F
    H -- Valid --> I["SETXATTR('user.sha256', 32B)<br/>with DTFS_XATTR_SET_FLAG_EXPECT_GEN<br/>& keep_ctime=true"]
    I --> S
```

### 3.1 Native Kernel Client (`kernel/dtfs.c`)

1. **Fast local tuple cache (exclusive mounts)**:
   Each `dtfs_inode` caches the 32-byte digest keyed by the 4-tuple
   `(claim_epoch, write_gen, i_size, i_mtime)`. Repeat queries on an unchanged
   inode return directly from RAM without any network RPC.
   - Including `claim_epoch` ensures a server restart or claim recovery never
     serves a pre-epoch digest for a reused inode number.
   - Any dirtying write immediately calls `dtfs_digest_local_drop(inode)`.
2. **Server-side persistence across cold mounts**:
   On a fresh mount (empty client page cache), `getxattr("user.sha256")` reads
   the precomputed 32-byte attribute directly from the server xattr store—no
   data pages are fetched (`read_requests` stays near zero).
3. **Deduplicated, batched on-demand hashing**:
   - Concurrent `getxattr` callers on the same inode serialize on
     `di->digest_lock` and re-check cache/server state so only **one** worker
     hashes the file with zero duplicate page reads.
   - `dtfs_digest_feed()` uses Linux kernel crypto (`crypto_alloc_shash("sha256")`,
     automatically leveraging x86 `SHA-NI` / ARMv8 Crypto extensions).
   - On exclusive mounts, uptodate pages already in the kernel page cache are
     hashed in place without network I/O; cold pages are fetched in coalesced
     16-page batches (`DTFS_DIGEST_BATCH_PAGES = 16`) via `DTFS_READ_BATCH`.
   - On shared mounts, pages are always read through the authoritative server
     read path so stale local pages from before a peer's write are never hashed.
4. **Metadata timestamp preservation (`keep_ctime = true`)**:
   Storing the side-car `user.sha256` attribute explicitly preserves both
   `ctime` and `mtime` on client and server (`crates/core/src/fs.rs` and
   `kernel/dtfs.c`), preventing spurious invalidations in tools (Bazel, `make`,
   `git status`) that inspect `ctime`.

### 3.2 Server-Authoritative Invalidation & Concurrency Safety

Both the kernel server (`kernel/srv/dtfs_srv_core.c`, `dtfs_srv_clone.c`) and
the Rust server (`crates/core/src/fs.rs`, `crates/server/src/native.rs`,
`crates/server/src/rpc.rs`) enforce strict **server-authoritative invalidation**:

1. **Drop before write acknowledgement**:
   Every content-affecting operation—`WRITE`, `WRITE_BATCH`, `FALLOC`,
   `SETATTR` (truncate/size change), `RENAME` target replacement, `CLONE` /
   snapshot restore, and `UNLINK`—atomically deletes `user.sha256` under the
   server inode lock **before** returning success to the caller.
2. **Optimistic content-generation precondition (`DTFS_CAP_DIGEST_VER`)**:
   To close the race window where Client A hashes content generation `G`, Client
   B overwrites the file to generation `G+1` (dropping `user.sha256`), and then
   Client A's delayed `SETXATTR` arrives:
   - Before hashing on a shared mount, Client A queries the server's content
     generation `G` via `GETATTR_FLAG_GEN` (after flushing server write buffers).
   - After hashing, Client A re-checks `(size, mtime, content_gen)` and issues
     `SETXATTR` with `DTFS_XATTR_SET_FLAG_EXPECT_GEN` carrying `G`.
   - If the server's live content generation no longer equals `G`, the server
     rejects the store with `-EAGAIN` (`digest_xattr_gen_rejects`), ensuring a
     stale digest is **never** published.
3. **Rust Server & FUSE3 Support**:
   - `dtfs-core::fs::Fs::xattr_or_lazy_digest()` computes and caches
     `user.sha256` on first query for both native DTF1 (`op=20`) and HTTP/gRPC
     (`xattr_get`) clients, and persists it in checkpoints/snapshots.
   - `dtfs-fuse` drains any pending asynchronous writeback for the inode (bounded
     to 2 s, failing open to `ENODATA` on timeout) before forwarding
     `getxattr("user.sha256")` to the server.

---

## 4. Configuration & Tuning

### 4.1 Bazel Workspace (`.bazelrc`)

Add these two startup lines to your workspace `.bazelrc` (already enabled in
this repository's `.bazelrc`):

```text
startup --digest_function=SHA256
startup --unix_digest_hash_attribute_name=user.sha256
```

### 4.2 Linux Kernel Client (`dtfs.ko`) Module Parameters

All parameters live under `/sys/module/dtfs/parameters/` and can be set at
`insmod` time or tuned dynamically at runtime (`0644`):

| Parameter | Default | Description |
| --- | --- | --- |
| `digest_xattr` | `1` | Master switch (`1` = enabled, `0` = disabled) |
| `digest_xattr_name` | `user.sha256` | Extended attribute name (must start with `user.`) |
| `digest_xattr_max_bytes` | `2147483648` (2 GiB) | Max file size for lazy SHA-256; larger files return `ENODATA` |
| `digest_xattr_workers` | `2` | Max concurrent digest worker threads |
| `digest_xattr_eager` | `0` | Opt-in background hashing after write settle (`0` = lazy-only default) |
| `digest_wait_ms` | `5000` | Max synchronous wait (ms) for lazy computation inside `getxattr` |

### 4.3 Kernel Server (`dtfs_srv.ko`) & Rust Server (`dtfs-server`)

- **`dtfs_srv.ko`**: `digest_xattr_name` module parameter (default
  `"user.sha256"`; empty string disables server-side tracking).
- **`dtfs-server`** environment variables:
  - `DTFS_DIGEST_XATTR=1|0` (default `1`)
  - `DTFS_DIGEST_XATTR_MAX_BYTES=<bytes>` (default `2147483648`, 2 GiB)

---

## 5. Verification & Observability

### Manual Verification with `getfattr`

```bash
# Verify raw 32-byte SHA-256 matches sha256sum
getfattr --only-values -n user.sha256 /mnt/dtfs/path/to/file | xxd -p -c 64
sha256sum /mnt/dtfs/path/to/file
```

### Kernel Client Counters (`/proc/dtfs-<id>/stats`)

| Counter | Meaning |
| --- | --- |
| `digest_xattr_gets` | Total `getxattr(user.sha256)` queries handled |
| `digest_xattr_lazy_sets` | Digests lazily computed on demand on first query |
| `digest_xattr_eager_sets` | Digests computed in background (always `0` in default lazy mode) |
| `digest_xattr_oversize` | Files skipped because `size > digest_xattr_max_bytes` |
| `digest_xattr_srv_reads` | Authoritative server xattr reads on shared mounts |
| `digest_xattr_ver_sets` | Generation-preconditioned `SETXATTR` stores accepted |
| `digest_xattr_ver_rejects` | Stale stores rejected by server generation check (`-EAGAIN`) |

### Kernel Server Counters (`/proc/dtfs_srv/stats`)

| Counter | Meaning |
| --- | --- |
| `digest_xattr_drops` | Authoritative invalidations triggered before content mutations |
| `digest_xattr_gen_rejects` | Stale preconditioned digest stores rejected |

---

## 6. Real-World Bazel Cold-Start Benchmarks

### Methodology

- **Testbed**: 16 vCPU / 64 GiB Linux `6.8.0-124-generic` (Ubuntu 24.04) with
  local NVMe storage, Bazel `9.3.2`.
- **Workload**: Real upstream repository
  [openai/codex](https://github.com/openai/codex) (`rust-v0.171.0`), tested at:
  - **`1x codex`**: `10,460` regular files, `106.73 MB`, 201 `BUILD.bazel` packages.
  - **`8x codex` monorepo**: `83,680` regular files, `853.85 MB` (simulating a
    large multi-tree monorepo).
- **Zero-compile digest trigger**: Plain `bazel query` stays in Skyframe Phase 1
  (package loading) and does not digest source files. Each benchmark therefore
  runs a zero-compile local `genrule` (`cmd = "printf ok > $@"`) depending on
  all source files, forcing 100% of files through Skyframe Phase 3
  `ArtifactFunction.createSourceValue()` with zero compiler noise.
- **Cold state per run**: Every round performs `umount` + fresh `dtfs mount`
  (or `echo 3 > /proc/sys/vm/drop_caches` for local NVMe `ext4`) and allocates a
  fresh empty `--output_base`. Bazel JVM server CPU (`utime + stime`) is read
  directly from `/proc/<bazel_server_pid>/stat`. All numbers are 3-round medians
  (`p50`).

### 6.1 Single-Command Cold `--output_base` Results (`p50`)

| Scale | Group | Cold Start Wall (`p50`, ms) | Bazel JVM CPU (`p50`, ms) | JVM Kernel `stime` (`p50`, ms) | `digest_xattr_gets` | Page Read Requests | Network RX (`rpc_rx_bytes`) |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: |
| **`1x codex`** (`10,460` files / `106.7 MB`) | DTFS without `user.sha256` | `2,460.80` | `19,260.0` | `1,220.0` | `0` | `25,567` | `109.98 MB` |
| **`1x codex`** | DTFS 1st cold lazy seed (`lazy_seed`) | `2,585.04` | `18,990.0` | `1,290.0` | `10,463` (`lazy_sets=10,463`) | `32,645` | `110.67 MB` |
| **`1x codex`** | **DTFS with `user.sha256` (cold mount)** | **`2,354.37`** | **`18,340.0`** | **`930.0`** | **`10,463`** (`lazy_sets=0`) | **`9`** | **`2.93 MB`** |
| **`1x codex`** | Local NVMe `ext4` (cold cache) | `2,297.54` | `18,960.0` | `970.0` | — | — | — |
| **`8x codex`** (`83,680` files / `853.8 MB`) | DTFS without `user.sha256` | `6,738.59` | `42,970.0` | `5,030.0` | `0` | `204,473` | `879.87 MB` |
| **`8x codex`** | DTFS 1st cold lazy seed (`lazy_seed`) | `6,682.79` | `41,450.0` | `6,820.0` | `83,683` (`lazy_sets=83,683`) | `260,993` | `885.19 MB` |
| **`8x codex`** | **DTFS with `user.sha256` (cold mount)** | **`5,352.39`** | **`39,120.0`** | **`4,120.0`** | **`83,683`** (`lazy_sets=0`) | **`9`** | **`23.50 MB`** |
| **`8x codex`** | Local NVMe `ext4` (cold cache) | `7,463.86` | `41,020.0` | `4,200.0` | — | — | — |

### 6.2 Fresh `--output_user_root` Two-Phase (`bazel query` + Digest Gate) Results (`p50`)

| Scale | Metric | DTFS without `user.sha256` | Local NVMe `ext4` (cold) | **DTFS with `user.sha256`** | vs. Plain DTFS | vs. Cold NVMe `ext4` |
| --- | --- | ---: | ---: | ---: | ---: | ---: |
| **`1x codex`** (`106.7 MB`) | Digest phase wall (`p50`) | `2,294.67 ms` | `2,083.87 ms` | **`1,944.12 ms`** | **`1.180x` (`-15.28%`)** | **`1.072x` (`-6.71%`)** |
| **`1x codex`** | Two-cmd JVM CPU (`p50`) | `24,500.0 ms` | `24,630.0 ms` | **`22,370.0 ms`** | **`-2,130 ms` (`-8.69%`)** | **`-2,260 ms` (`-9.18%`)** |
| **`8x codex`** (`853.8 MB`) | Digest phase wall (`p50`) | `5,145.40 ms` | `6,005.85 ms` | **`4,017.08 ms`** | **`1.281x` (`-21.93%`)** | **`1.495x` (`-33.11%`)** |
| **`8x codex`** | Two-cmd JVM CPU (`p50`) | `51,120.0 ms` | `50,640.0 ms` | **`47,020.0 ms`** | **`-4,100 ms` (`-8.02%`)** | **`-3,620 ms` (`-7.15%`)** |

### Key Takeaways

1. **Eliminates 97.3% of file-content network reads**: On `8x codex` (`83,680`
   files), `read_requests` drops from `204,473` to **`9`** (only top-level
   `BUILD.bazel` / `MODULE.bazel` files are read) and DTF1 RX traffic drops from
   `879.87 MB` to **`23.50 MB`**.
2. **Scales linearly and outperforms cold local NVMe `ext4`**: At `8x` scale,
   cold-mount DTFS finishes **28.29% faster** end-to-end (`1.395x`) and **33.11%
   faster** in the digest phase (`1.495x`) than cold local NVMe `ext4`, because
   reading 32-byte metadata xattrs avoids 853 MB of disk reads and JVM SHA-256
   computation (`3.85–4.10 CPU-s` saved per cold start).
3. **Zero penalty on first cold lazy seed**: Even on the very first access when
   no digests exist yet (`lazy_seed`), total wall time (`6,682.79 ms`) matches
   the non-xattr baseline (`6,738.59 ms`) while populating all `83,683` digests
   for every subsequent build.
