# DTFS wire protocols

## fuse/v1/fuse.proto — FROZEN 2026-11-11

FUSE daemon metadata/control plane. Orchestrator-frozen contract; do not edit
without a new orchestrated round (breaking changes go to a new package
`dtfs.fuse.v2`; v1 fields are append-only).

Rules:

- Transport is gRPC (tonic, HTTP/2). The FUSE daemon MUST NOT use the JSON RPC
  transport. Concurrent RPCs are mandatory: work is multiplexed over a shared
  channel/connection, and no dispatcher may serialize metadata RPCs.
- `--data-transport=json` is rejected for FUSE mounts. The flag values that
  remain for FUSE select only the raw data path.
- File data is NOT in this contract. The data plane stays on the raw binary
  endpoints (`/raw/*`, batch READ_BATCH/WRITE_BATCH, DTF1 native listener).
- Error model: every reply carries `errno` + `message`. Business errnos
  (EBUSY/EAGAIN/ENOENT/...) travel inside the message and are surfaced as
  Linux errno values; gRPC status codes are reserved for transport/auth
  failures. EAGAIN/EBUSY are retryable backpressure and are never mapped to a
  page error / EIO.
- Auth: `authorization: Bearer <token>` per-call metadata; UNAUTHENTICATED is
  returned before dispatch. Identity semantics match the HTTP transport.
- Claims: gRPC Claim/ClaimRelease share the single server claim registry with
  HTTP ops and DTF1 native op33 (same epoch, lease, tombstone, and
  `claim_root_allow` rules).

Build pattern (mirrors `crates/csi/build.rs`): `tonic-build 0.11` +
`protoc-bin-vendored 3.1.0`, compiling `proto/fuse/v1/fuse.proto` relative to
the crate manifest (include path must cover `proto/`).

## JSON RPC

`crates/server/src/rpc.rs` JSON endpoints remain for admin/CLI/legacy HTTP
tools only. FUSE-adjacent tooling must use protobuf.

## Additive v1 changes

- 2026-11-11: `Lookup` (single-RPC name resolution; list-parent forbidden).
- 2026-11-11: `MetadataBatch` — metadata-only batched ops (<=64 items / <=256 KiB,
  per-item errno, no data payloads). File data remains on the raw plane; a
  combined create+write+close single-RTT path is DTF1 op35 on the kernel
  channel, not gRPC.

- 2026-11-16: `MountPrefetch` — mount-time prefetch stream (additive). One
  server-streaming RPC carrying bounded directory snapshots first, then
  recently-hot file blobs (meta + ordered data frames), then one stats item.
  Advisory only: any failure/cancel degrades to the ordinary List/Lookup/data
  reads and never fails the mount. Budgets are declared by the client and
  clamped by the server (see `prd/mount-prefetch.md`).
