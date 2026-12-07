# DTFS Agent Engineering, Verification & Release Governance Contract

This document defines mandatory engineering, branching, repository-boundary,
verification, and release rules for all DTFS development and automation agents.
Every agent working on DTFS MUST read and enforce these rules without exception.

---

## 1. Branching & Release Isolation Rules

1. **Active Version Branch Only**:
   - All ongoing feature development, stabilization, and bug fixes for a release
     cycle MUST be committed exclusively to the version development branch
     (e.g., `0.3.0`).
   - Direct commits to `main`, merging into `main`, or creating `release/*` or
     `stable` branches/tags are **STRICTLY FORBIDDEN** until the full release
     certification gate in Section 2 passes and a signed verification receipt
     is issued by `dtfs-verify`.
2. **Version Stamping**:
   - During development on a version branch, `VERSION` and workspace package
     versions carry a prerelease suffix (e.g., `0.3.0-dev`).
   - Stamping the final release version (e.g., `0.3.0`), merging into `main`,
     cutting `release/<version>`, and tagging `v<version>` happen **only**
     after the full release gate passes.

---

## 2. Hard Release Certification Gate (Zero Waiver)

No version may be merged to `main`, promoted to `stable`, or cut as
`release/<version>` unless **ALL** of the following gates pass against the exact
release candidate commit SHA:

1. **Kernel Client (`dtfs.ko`) Long-Soak Certification**:
   - Continuous runtime **≥ 8 hours** (release target: **12 hours**).
   - Cumulative files written **≥ 50,000,000 (50M) files** with end-to-end
     content/digest verification and mixed metadata/rename/unlink/xattr/ACL/QoS
     traffic.
   - **0** POSIX/I/O/CRC errors, **0** kernel oops / `BUG` / `WARN` /
     `hung_task` / slab leaks, and stable bounded inode/dentry/page caches.
2. **FUSE v2 Client (`dtfs-fuse`) Long-Soak Certification**:
   - Continuous runtime **≥ 8 hours** (release target: **12 hours**).
   - Cumulative files written **≥ 50,000,000 (50M) files** with end-to-end
     content/digest verification and cross-client coherence checks.
   - **0** POSIX/I/O/CRC errors, **0** daemon or CSI Pod restarts, **0**
     checkpoint failures, and RSS/pinned-inode counts strictly bounded within
     configured hard limits.
3. **Full POSIX Semantics & Kernel-vs-FUSE Parity Suite**:
   - 100% pass across all four deployment modes: remote Kernel (`dtfs.ko`),
     remote FUSE v2 (`dtfs-fuse`), local-server FUSE (`libdtfs_local_server.so`),
     and local-server Kernel (`dtfs_srv_local.ko`).
   - Complete parity between Kernel and FUSE clients (including 64-byte hex
     `user.sha256`, POSIX ACLs, `fallocate`, distributed locks, `EDQUOT`/`ENOSPC`/
     `EACCES`/`EMFILE`, and `statfs` semantics).
4. **All Accumulated Unit & CI Scenario Tests**:
   - Every function-level unit test (Rust core/server/client/FUSE/CLI/CSI,
     Kernel C, Web UI) and every accumulated CI scenario / E2E test must pass
     with zero skipped or waived failures.
5. **Strip, Boundary & Zero-Leak Audit**:
   - Verified zero server/private-test leakage into `dtfs-client`.
   - Verified zero internal domains, private IP ranges, credentials, or source
     paths in public source and stripped release binaries.
   - Verified `libdtfs_local_server.so` (`strip --strip-all`, whitelist exports
     only, zero remote listeners) and `dtfs_srv_local.ko` (`strip --strip-debug`
     only to preserve ELF relocations, single `dtfs_local_transport_ops_v1`
     export, zero kernel socket imports).
6. **Signed `dtfs-verify` Release Receipt**:
   - `dtfs-verify` emits an immutable release receipt binding the exact commit
     SHAs across `dtfs-server`, `dtfs-client`, and `dtfs-verify` together with
     all gate evidence.

---

## 3. Strict Prohibition Against Abusing Long-Soak Runs

- **DO NOT** run multi-hour / 50M-file long-soak tests for minor features,
  refactors, documentation edits, or localized bug fixes.
- During routine feature and bugfix development on the version branch, run
  fast targeted unit tests, compilation checks, and focused scenario tests only.
- **ONLY** execute the multi-hour long-soak certification suite and cut
  `stable` / `release/<version>` branches when explicitly assigned a **version
  release task**.

---

## 4. Three-Repository Boundary Rules

DTFS is strictly partitioned into three repositories with enforced build and
dependency isolation:

| Repository | Visibility | Scope | Forbidden Contents |
| --- | --- | --- | --- |
| **`dtfs-server`** | **PRIVATE** | `crates/core`, `crates/server` (`remote-server` / `local-only` mutually exclusive features), `crates/local-server-ffi` (`libdtfs_local_server.so`), `crates/s3`, `crates/kep-exporter`, `crates/csi-operator`, `kernel/srv` (`dtfs_srv.ko` & `dtfs_srv_local.ko`), `web/` (`dtfsmgr`), `bpf/`, server packaging & strip pipelines | Open-source client crates (`dtfs-client` dev/runtime deps), `dtfs-verify` private test suites |
| **`dtfs-verify`** | **PRIVATE** | Full function-level unit test harness, full POSIX compliance suite, cross-client Kernel-vs-FUSE parity matrix, E2E scenario suite, multi-node 12h/50M long-soak framework, strip/zero-leak audit gates, release receipt signer | Never published publicly |
| **`dtfs-client`** | **PUBLIC (Open Source)** | `crates/proto-types`, `crates/client`, `crates/clientd`, `crates/fuse`, `crates/cli`, `crates/csi`, `crates/gitcache`, `crates/gitworktree`, `kernel/` client (`dtfs.ko`, `dtf1_proto.h`, `dtfs_local_transport.h`), `include/dtfs_local_server.h`, `proto/`, sanitized `charts/dtfs-csi`, `docs/`, and prebuilt stripped `libdtfs_local_server.so` / `dtfs_srv_local.ko` release artifacts for local all-in-one mode | **ZERO** `crates/core`/`server`/`s3`/`csi-operator`/`kernel/srv`/`web` sources; **ZERO** private test suites (`tests/`, `ci/`, `kernel/tests/`); **ZERO** `dtfs-core` dependencies in any client crate; **ZERO** internal hostnames, IPs, bucket names, or unstripped debug/symbol sections |

### Dependency Direction Invariants
- Client crates (`crates/client`, `crates/clientd`, `crates/fuse`, `crates/cli`,
  `crates/csi`, `crates/gitcache`, `crates/gitworktree`) MAY depend on
  `dtfs-proto-types`, and MUST NEVER depend on `dtfs-core` or `dtfs-server`
  (not even in `[dev-dependencies]`).
- `crates/proto-types` MUST carry only minimal serialization/libc dependencies
  (`serde`, `serde_json`, `libc`) with zero network, crypto, compression, or
  storage-engine dependencies.
- `crates/server` MUST NEVER depend on `dtfs-client` (not even in
  `[dev-dependencies]`), so `dtfs-server` compiles and passes its unit tests
  completely standalone.
- Cross-crate client↔server integration tests live exclusively in
  `tests/integration` (and `dtfs-verify`), never inside client or server crates.
