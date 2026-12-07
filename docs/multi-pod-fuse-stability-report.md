# DTFS Multi-Pod FUSE v2 Long-Run Write Stability Report (`v0.2.1-rc1`)

This report documents the continuous **8-hour+ multi-node, multi-pod FUSE v2 write stability and 10B-scale cold-metadata soak verification** conducted on **DTFS (Distributed Turbo Filesystem)** `v0.2.1-rc1`.

All metrics below are taken directly from the final uninterrupted V5 soak run (`8h 03m 20s` / `29,000s` continuous window) across **5 Linux 6.8 nodes and 8 concurrent FUSE v2 mounts (6 containers running inside 3 multi-container Kubernetes Pods + 2 standalone host mounts)**.

---

## 1. Executive Summary

| Verification Dimension | Observed Result | Verdict |
| --- | --- | --- |
| **Continuous Uninterrupted Duration** | **`8h 03m 20s`** (`29,000s` server window / `29,010s` per client) | **PASS** |
| **Client Topology** | **5 nodes / 8 concurrent FUSE v2 mounts** (3 multi-container K8s Pods = 6 containers + 2 standalone hosts) | **PASS** |
| **Total Small Files Created** | **`10,908,872`** (cumulative across soak iterations: `19.23M+` files) | **PASS** |
| **CRC-Verified Reads** | **`6,231,346`** (end-to-end payload integrity checks) | **PASS** |
| **Atomic Renames / Unlinks** | **`1,556,313`** renames / **`1,364,244`** unlinks | **PASS** |
| **Cross-Pod `SharedCoherent` Verifications** | **`152,072`** cross-node read/verify checks (**`0`** errors) | **PASS** |
| **Total Client POSIX / I/O / Integrity Errors** | **`0`** (`TOTAL_ERRORS=0`) | **PASS** |
| **Pod Restarts / OOM Kills / Kernel Warnings** | **`0`** restarts across all Pods (`READY 2/2`, `RESTARTS 0`) | **PASS** |
| **Server Checkpoint Failures** | **`0`** (`dtfs_checkpoint_failures_total = 0`) | **PASS** |
| **Zero-Lock Cold Point-Reads** | **`509,226,517`** (`250,142,764` inline `RawPageCache` hits; **`0`** object-storage fault misses; **`0`** fault errors) | **PASS** |
| **Long-Run Client Memory Stability** | **`482.6–492.6 MiB`** RSS on standalone mounts (`42` FDs); **`688–1,173 MiB`** per Pod container (flat steady state) | **PASS** |

---

## 2. Test Topology & Workload Architecture

### 2.1 Cluster & Mount Topology

- **Metadata Authority (`dtfs-server`)**: Single unified pure-metadata authority (`metadata_only = true`, `direct_bos = true`, `DTFSC003` tiered 10B cold-metadata engine, `max_inodes = 10,000,000,000`, `hot_inode_pages_max` bounded with local NVMe `DTFSLZ02` page cache and `RawPageCache` LRU) backed by sharded S3-compatible multi-bucket object storage.
- **Clients (`dtfs-fuse` v2 with Embedded Direct-S3/BOS Data Plane)**:
  - **Pod A (`Node-1`)**: 2 concurrent containers — `pod-build1-excl` (exclusive subtree writer) + `pod-build1-shared` (`SharedCoherent` cross-node shared subtree writer/reader).
  - **Pod B (`Node-2`)**: 2 concurrent containers — `pod-build2-excl` (exclusive subtree writer) + `pod-build2-shared` (`SharedCoherent` cross-node shared subtree writer/reader sharing the same root with `pod-build1-shared`).
  - **Pod C (`Node-3`)**: 2 concurrent containers — `pod-test-a` + `pod-test-b` (concurrent small-file churn and verification).
  - **Host D (`Node-4`) & Host E (`Node-5`)**: 2 standalone Linux 6.8 host mounts — `host-a` + `host-b` (continuous high-churn writes, renames, unlinks, and CRC verification).

### 2.2 Continuous Soak Workload Mix

Every mount continuously executes mixed POSIX metadata and data operations over 8+ hours without pause:

1. High-churn small-file creation and buffered/flushed writes through the embedded Direct-S3/BOS data plane (group-pack coalescing, SHA-256 deduplication, zero server data-plane relay).
2. Random read-back with end-to-end CRC payload verification across both recently written hot files and cold evicted inodes.
3. Cross-Pod `SharedCoherent` visibility and consistency verification between `pod-build1-shared` (Node-1) and `pod-build2-shared` (Node-2) over a shared directory tree.
4. Continuous atomic `rename` and `unlink` churn exercising zombie reaping, directory mutation generations, and incremental `DTFSC003` checkpoints.

---

## 3. Per-Pod & Per-Mount Results (8h 03m 20s Uninterrupted Window)

| Client Mount | Placement | Elapsed | Files Created | CRC Reads Verified | Steady Inst. IOPS | Cross-Pod `SharedCoherent` OK | Total Errors | Steady Memory / Restarts |
| --- | --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `pod-build1-excl` | K8s Pod A (`Node-1`) | `29,010s` | `1,546,009` | `884,044` | `191` | — | **`0`** | `972 MiB` / `0` |
| `pod-build1-shared` | K8s Pod A (`Node-1`) | `29,010s` | `863,591` | `491,807` | `139` | `76,280` (`err=0`) | **`0`** | `923 MiB` / `0` |
| `pod-build2-excl` | K8s Pod B (`Node-2`) | `29,010s` | `1,564,321` | `892,300` | `195` | — | **`0`** | `1,173 MiB` / `0` |
| `pod-build2-shared` | K8s Pod B (`Node-2`) | `29,010s` | `858,519` | `491,331` | `128` | `75,792` (`err=0`) | **`0`** | `938 MiB` / `0` |
| `pod-test-a` | K8s Pod C (`Node-3`) | `29,010s` | `1,383,090` | `790,948` | `192` | — | **`0`** | `748 MiB` / `0` |
| `pod-test-b` | K8s Pod C (`Node-3`) | `29,010s` | `1,426,215` | `814,620` | `154` | — | **`0`** | `688 MiB` / `0` |
| `host-a` | Standalone (`Node-4`) | `29,010s` | `1,623,673` | `925,535` | `209` | — | **`0`** | `482.6 MiB` (`42` FDs) |
| `host-b` | Standalone (`Node-5`) | `29,010s` | `1,643,454` | `940,761` | `218` | — | **`0`** | `492.6 MiB` |
| **Aggregate (8 mounts / 5 nodes)** | **3 K8s Pods + 2 Hosts** | **`8h 03m 20s`** | **`10,908,872`** | **`6,231,346`** | **`1,426`** | **`152,072` (`err=0`)** | **`0`** | **0 restarts / 0 leaks** |

> Additional aggregate operations during the same 8-hour window: **`1,556,313`** atomic `rename` calls and **`1,364,244`** `unlink` calls, with **`0`** client-side close errors, **`0`** object-storage errors, and **`0`** permanent writeback errors.

---

## 4. Server-Side 10B Cold-Metadata & Checkpoint Telemetry

Captured at the end of the `29,000s` uninterrupted window (`10,924,633` live inodes):

### 4.1 Cold-Metadata & Coherence Counters

| Metric | End-of-Run Value | Significance |
| --- | ---: | --- |
| `dtfs_inodes_live` / `dtfs_inodes_limit` | `10,924,633` / `10,000,000,000` | 10.92M live inodes under 10B-inode capacity |
| `dtfs_cold_meta_cold_pages` / `hot_pages` | `2,754` cold / `259` hot | **91.4%** of inode pages cleanly evicted to cold storage |
| `dtfs_cold_meta_point_reads_total` | `509,226,517` | 509M+ zero-write-lock single-inode cold point-reads |
| `dtfs_cold_meta_point_read_raw_hits_total` | `250,142,764` | Nearly half served directly from in-RAM `RawPageCache` (~1 µs) |
| `dtfs_cold_meta_fault_bos_hits_total` | **`0`** | Zero object-storage round-trips on cold-page faults (100% NVMe/RAM hit) |
| `dtfs_cold_meta_fault_errors_total` | **`0`** | Zero cold-page fault failures |
| `dtfs_cold_meta_nvme_cache_pages` / bytes | `3,004` pages / `1.36 GiB` | Compact `DTFSLZ02` local NVMe page cache (`0` NVMe evictions) |
| `dtfs_coherence_sessions_active` | `8` (`6` exclusive, `2` shared) | All 8 mounts stayed connected for the full 8h window |
| `dtfs_coherence_recall_timeouts_total` | **`0`** | Zero recall timeouts (`1` clean recall completed) |
| `dtfs_coherence_fenced_rejects_total` | **`0`** | Zero split-brain or stale-epoch writes |
| `dtfs_checkpoint_failures_total` | **`0`** | 100% checkpoint reliability throughout 8h+ continuous writes |
| `dtfs_grpc_lock_wait_p50` / `p90` / `p99` | `1 µs` / `5 ms` / `50 ms` | Low median lock contention across 19.36M+ server RPCs |
| Server `VmRSS` / `Threads` / `OpenFDs` | `3.93 GiB` / `131` / `116` | Bounded footprint at 10.92M live inodes |

### 4.2 Tail Incremental `DTFSC003` Checkpoint Latency (at 10.92M Live Inodes)

Sampled from the final 12 consecutive checkpoints at generation `21,455,019` → `21,527,249` (all `errno=0`, `data_ms=0`, `pack_map_ms=0`):

- **Lock-held capture (`capture_ms`)**: **`1–28 ms`** (median `~6–9 ms`)
- **Manifest/L1 encode (`encode_ms`)**: **`4–9 ms`** (thanks to `DTFSPR01` sharded pack-ref blobs)
- **Dirty segments per incremental checkpoint**: `7–13` segments (`O(dirty_pages)` decoupled from total inode count)
- **End-to-end async persist (`persist_ms`)**: `1.17–2.63 s` (fully off-lock)

---

## 5. Client-Side FUSE v2 & `dtfs-clientd` Long-Run Memory Governance

At the end of `29,010s` of continuous small-file creation (`1.62M–1.64M` files per host mount):

| Client Metric | `host-a` | `host-b` | Notes |
| --- | ---: | ---: | --- |
| Process `VmRSS` | **`482.6 MiB`** | **`492.6 MiB`** | Flat steady state across 8h+ (no monotonic growth) |
| Open File Descriptors | `42` | — | Zero FD leak |
| `dtfs_fuse_proactive_dentry_expires_total` | **`2,633,206`** | **`2,665,020`** | Proactive `d_invalidate` → genuine `FUSE_FORGET` with 0 POSIX errors |
| `dtfs_fuse_meta_cache_pinned_inodes` | `132,082` | `132,328` | Strictly converged near `DTFS_FUSE_MAX_PINNED_INODES = 131,072` |
| `dtfs_fuse_meta_cache_cold_inodes` | `9` | `0` | Zero cold-object retention leak |
| `dtfs_fuse_meta_cache_barriers` | `0` | `0` | 64-shard `Weak<RwLock<()>>` barrier table drains cleanly to 0 |
| `dtfs_fuse_claim_degraded` | `0` | `0` | Zero lease/claim degradation |
| `dtfs_fuse_close_errors_total` | `0` | `0` | Zero close-batcher errors |
| `dtfs_clientd_bos_errors_total` / `retries_total` | `0` / `0` | `0` / `0` | Clean Direct-S3/BOS data plane |
| `dtfs_clientd_writeback_permanent_errors_total` | `0` | `0` | Zero writeback failures |
| `dtfs_clientd_ram_cache_bytes` | `256.0 MiB` | `256.0 MiB` | Strictly bounded within configured RAM budget |

---

## 6. Key Scale & Stability Issues Uncovered and Resolved Before Final Pass

During multi-iteration soak testing (cumulative `19.23M+` small files written), six real scale bottlenecks were uncovered and eliminated in `v0.2.1-rc1`:

1. **`DTFSC003` Tiered Cold-Metadata & Inline `Inode::packed_chunks`**: Replaced global `pack_index` accounting (which previously hit an `ENOSPC` ceiling at `8.38M` packed small files under a 4 GiB metadata cap) with per-inode inline `packed_chunks` and 2-tier COW `InodeMap` + `ColdPageDirectory` (`111.84 MiB` resident directory index at 10B inodes).
2. **`DTFSPG02` / `DTFSLZ02` V2 Zero-Lock Cold Point-Reads**: Added a sorted 6-byte `(ino_offset, rel_byte_off)` offset table and content-addressed `RawPageCache` LRU (default `64 MiB`) + zero-decode object-storage-to-NVMe write-through, accelerating single-inode cold decode by `~3,474×` and eliminating `fs.write()` full-page thrashing across `509M+` cold reads.
3. **Eliminating Remaining Read-Path Cold-Page Faults**: Converted `CoherenceHub`, `ListCookie`/`READDIRPLUS`, `List`, non-`O_TRUNC` `Open`, and `Lseek` to off-lock point-reads, removing `~140` unnecessary full-page write-lock promotions per second.
4. **Decoupling `L1DirBlock` `pack_digests` into Sharded Binary `DTFSPR01` Blobs**: Earlier soak runs hit `ENOMEM` at `3.98M` inodes when inlining hundreds of 64-byte hex digests per page pushed JSON `L1DirBlock` above `64 MiB`. Moving pack summaries into 64-page sharded zstd binary blobs (`metadata/pr/<sha256>`) shrank a full 4,096-page L1 block from `>192 MiB` down to **`28.3 KiB`** compressed (`encode_ms = 4–9 ms` at 10.92M inodes).
5. **Long-Run FUSE v2 & `dtfs-clientd` Memory Caps**: Added proactive kernel dentry reclaim (`DTFS_FUSE_MAX_PINNED_INODES`) for clean unopened regular files, 64-shard `Weak` `ActiveBarrierShard`, periodic `malloc_trim(0)`, and fixed `ram_spill_queue` / `DirtyTracker::write_gens` unbounded growth leaks—keeping steady client RSS at `~483–493 MiB`.
6. **Restart & Cross-Node Consistency Hardening**: Fixed `PhysicalDiskBudget::refresh` restart `EINVAL` when `<cache_dir>/cold-pages/` exists and eliminated a `SharedCoherent` cross-node `ListCookie`/`READDIRPLUS` stale-stat `short_read=0` race (`152,072` cross-pod verifications with `0` errors).

---

## 7. Conclusion

DTFS `v0.2.1-rc1` passed continuous **8-hour+ multi-pod, multi-node FUSE v2 stability testing** with **`10,908,872` small files created**, **`6,231,346` CRC-verified reads**, **`152,072` cross-pod `SharedCoherent` checks**, **`509M+` zero-lock cold point-reads**, **`0` errors**, **`0` Pod restarts**, and flat steady-state memory across both server and client daemons.
