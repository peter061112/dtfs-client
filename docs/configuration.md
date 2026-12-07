# DTFS Configuration Reference

Example configuration files are located in [`config/`](../config/):

- `config/server.local-test.json` — Local directory backend for development/testing
- `config/server.example.json` — Production single-bucket S3 configuration
- `config/server.multi-bucket.example.json` — Multi-bucket sharded S3 layout
- `config/server.performance.json` — High-throughput write/checkpoint profile

See [`config/README.md`](../config/README.md) for deep technical details on
grouped overwrites, admission control v2, local read cache, and staging bounds.

---

## 1. Server JSON Configuration (`dtfs-server`)

### Listeners & Paths

| Field | Type | Description |
| --- | --- | --- |
| `listen` | `string` | Primary HTTP/JSON RPC & Web UI address (e.g. `"0.0.0.0:7900"`) |
| `health_listen` | `string?` | Optional separate readiness listener serving `/healthz` after recovery |
| `native_listen` | `string?` | Optional DTF1 binary TCP listener for `dtfs.ko` kernel clients (e.g. `"0.0.0.0:7922"`) |
| `cache_dir` | `string` | Private per-process local staging & cache directory (never share across processes) |
| `web_dir` | `string?` | Optional path to built React Web UI `dist/` assets |
| `production` | `bool` | When `true`, rejects `test_only: true` accounts |

### Persistence Backend (Configure Exactly One)

- **`local_backend`**: Directory path string (single-node test fixture only).
- **`s3`** (single bucket):
  `endpoint`, `bucket`, `prefix`, `region`, `access_key_env`, `secret_key_env`.
- **`s3`** (multi-bucket sharded layout):
  `layout_epoch` + `targets[]`, where exactly one target has
  `"role": "metadata-data"` and remaining targets have `"role": "data"`.

> Credentials are always loaded from environment variables named by
> `access_key_env` / `secret_key_env` / `password_env` / `token_env` and are
> never placed directly in JSON files or CLI arguments.

### Memory, Disk & Admission Limits (`limits`, `admission`)

| Field | Description |
| --- | --- |
| `limits.memory_bytes` | Hard in-memory working-set budget |
| `limits.hot_bytes` | Hot cache memory allocation |
| `limits.inflight_bytes` | Bounded in-flight RPC payload memory |
| `limits.metadata_bytes` | Metadata tree & xattr memory budget |
| `limits.disk_bytes` | Staging disk capacity budget under `cache_dir` |
| `limits.logical_bytes` | Logical filesystem quota |
| `limits.stage_timeout_ms` | Foreground bound for atomic staging write (`1..=600000`, default `2000`) |
| `admission.pending_bytes` | In-flight checkpoint persist byte gate (default `memory_bytes / 4`) |
| `admission.dirty_warn_ms` | Warning threshold for unpersisted dirty age (default `30000`) |
| `admission.dirty_reject_ms` | Backpressure rejection threshold (default `120000`, returns `EBUSY` / HTTP `503`) |

### Hotness & Mount Prefetch (`hot`, `prefetch`, `meta_cache`)

- `hot`: `{ "enabled": true, "entries": 1048576, "epoch_ms": 600000 }`
- `prefetch`: bounds hot directory entries, metadata bytes, and hot file blob
  prefetch served to newly mounted clients via DTF1 `MOUNT_PREFETCH(44)`.
- `meta_cache`: bounds server-side directory listing cache entries and bytes.

---

## 2. Lazy `user.sha256` Settings

### Server Environment Variables (`dtfs-server`)

| Variable | Default | Description |
| --- | --- | --- |
| `DTFS_DIGEST_XATTR` | `1` | Enable lazy `user.sha256` generation (`0` or `false` disables) |
| `DTFS_DIGEST_XATTR_MAX_BYTES` | `2147483648` (2 GiB) | Maximum file size eligible for lazy SHA-256 calculation |

### Kernel Client Parameters (`dtfs.ko`)

Inspect or adjust at runtime under `/sys/module/dtfs/parameters/`:

- `digest_xattr` (default `1`)
- `digest_xattr_name` (default `user.sha256`)
- `digest_xattr_max_bytes` (default `2147483648`)
- `digest_xattr_workers` (default `2`)
- `digest_xattr_eager` (default `0`, pure lazy mode)
- `digest_wait_ms` (default `5000`)

---

## 3. FUSE Mount Cache Profiles (`dtfs mount --driver fuse`)

| Profile | Write Behavior | Intended Use |
| --- | --- | --- |
| `compatible` (default) | Direct / conservative metadata TTL | Shared multi-client directories |
| `isolated-cache` | Kernel page cache + write-through, configurable `--metadata-ttl-ms` (`1..=2000`) | Single-writer build workspace |
| `isolated-writeback` | Buffered kernel page-cache writeback + durable `fsync` | High-throughput isolated CI workspace |
