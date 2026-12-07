# DTFS Usage Reference

DTFS (Distributed Turbo Filesystem) is a high-performance distributed filesystem designed for
build-intensive CI/CD workloads, Bazel monorepos, and ephemeral compute nodes.

## Server Startup

Configure exactly one persistent backend in your server JSON config:

- `s3`: Single-bucket or multi-bucket S3-compatible object storage (credentials
  are injected through named environment variables, never stored in config).
- `local_backend`: Local directory backend for single-node testing and
  integration fixtures.

Give each `dtfs-server` instance a private `cache_dir`, explicit memory/disk
`limits`, and `users` (with secrets referenced via `*_env` fields). Start the
server with:

```bash
dtfs-server /path/to/server.json
```

HTTP endpoints available independently of the optional React Web UI (`web_dir`):

- `GET /healthz` — readiness / liveness check (optionally bound to a separate
  `health_listen` address)
- `GET /metrics` — Prometheus metrics
- `GET /openapi.json` — OpenAPI 3 specification
- `GET /usage.md` — this reference document

## JSON RPC & Authentication

Authenticated clients send `POST /api/v1/rpc` with `Authorization: Bearer <token>`
and a JSON body such as:

```json
{ "op": "stat", "args": { "path": "/" } }
```

Responses use `{ "ok": true, "result": ... }` on success and
`{ "ok": false, "error": { "code": ..., "message": ... } }` on failure.

Writes complete asynchronously in memory/staging; `fsync` and `snapshot` wait
for durable checkpoint persistence on the configured backend.

## Mounting (Kernel Client & FUSE)

- **Native Linux 6.8+ kernel client (`dtfs.ko`)**: Speaks the DTF1 binary TCP
  protocol directly to `native_listen` (or `dtfs_srv.ko`), providing full kernel
  page-cache integration, writeback buffering, hot mount prefetch, and lazy
  on-demand `user.sha256` digest xattrs for Bazel.
- **Userspace FUSE client (`dtfs mount --driver fuse`)**: Uses `libfuse3` and
  supports `--cache-profile=compatible`, `--cache-profile=isolated-cache`, and
  `--cache-profile=isolated-writeback` (single-writer workspace lanes).

Run `dtfs --help` and `dtfs mount --help` for the complete CLI flag reference.

## Bazel Cold-Start Acceleration (`user.sha256`)

DTFS lazily computes and caches raw 32-byte SHA-256 digests in the
`user.sha256` extended attribute on first `getxattr` (with server-authoritative
invalidation on every content write). Enable it in `.bazelrc`:

```text
startup --digest_function=SHA256
startup --unix_digest_hash_attribute_name=user.sha256
```

## Authority & Peer Model

Each persistent backend prefix allows exactly one metadata authority. Data-only
peers may share immutable read workloads against the same prefix using their
own private `cache_dir`.

## Local Single-Node All-in-One Mode

`dtfs-client` supports zero-network local mounts backed by stripped local server
artifacts (`libdtfs_local_server.so` for FUSE v2 and `dtfs_srv_local.ko` for
`dtfs.ko -o transport=local`), verified via `artifacts/local-server-manifest.json`.
