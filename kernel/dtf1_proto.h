/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTF1 wire protocol definitions, frozen 2026-11-11 (UC-031 P0/T1).
 *
 * Rules frozen here:
 *   - The control-channel wire version is always DTFS_VERSION (1). It is
 *     never bumped for a new opcode or capability.
 *   - New capabilities are negotiated with DTFS_CAPS (34); the data-plane
 *     sub-protocol DTF1-D negotiates its own version in the CAPS exchange.
 *   - An unknown opcode returns ENOSYS and keeps the connection usable.
 *   - All multi-byte wire fields are big-endian.
 *
 * Single source of truth shared by both the client module (`dtfs.ko`) and
 * server modules (`dtfs_srv.ko`, `dtfs_srv_local.ko`).
 */
#ifndef DTF1_PROTO_H
#define DTF1_PROTO_H

#include <linux/types.h>
#include <linux/ioctl.h>
#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/math64.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#define BUILD_BUG_ON(condition) _Static_assert(!(condition), #condition)
#endif

#ifndef __packed
#define __packed __attribute__((packed))
#endif

#define DTFS_MAGIC 0x44544631U
#define DTFS_VERSION 1U
#define DTFS_MAX_PAYLOAD (1024U * 1024U)
#define DTFS_MAX_TOKEN 4096U
#define DTFS_OPCODE_MIN 1U
#define DTFS_OPCODE_MAX 50U /* 2026-12-07: v0.3 QOS_POLICY(47), LOCK(48), FALLOCATE(49), ACL_POLICY(50) */
/* DTFS_META_BATCH(35): bounded ordered metadata batch (frozen 2026-11-11,
 * layout below; authoritative comment in crates/server/src/dtf1_meta.rs). */
#define DTFS_META_MAX_ITEMS 32U
#define DTFS_META_ITEM_BYTES 56U
#define DTFS_META_HEADER_BYTES 8U
#define DTFS_META_SLOT_FLAG (1U << 0)
#define DTFS_META_SLOT_TAG (1ULL << 63)
#define DTFS_BATCH_MAX_ITEMS 32U
#define DTFS_LOOKUP_BATCH_MAX 16U
/* INO_LEASE(41) reply: base(be64) + count(be32) + reserved(be32). */
#define DTFS_INO_LEASE_BASE  (1ULL << 40)
#define DTFS_INO_LEASE_COUNT (1U << 18)
struct dtfs_ino_lease { __be64 base; __be32 count; __be32 reserved; } __packed;
/* JOURNAL(42): request = be32 count + count x {be32 type, be32 body_len, body};
 * reply  = be32 count + count x {be32 errno}.  Records are applied in order.
 *
 * v1 (legacy): no frame-generation identity; every type is idempotent so a
 * frame retried after a transport error can be replayed wholesale.  Name
 * replacement by another writer is silently skipped (replay and conflict are
 * indistinguishable).
 *
 * v2 (capability DTFS_CAP_JOURNAL_V2): the request header carries the frame
 * generation: fh = claim epoch the frame was built under, offset = the seq
 * (client journal_enq value) of the frame's first record, flags bit0 =
 * DTFS_JOURNAL_FLAG_HAS_SEQ.  The server validates fh against the
 * connection's current claim epoch (mismatch -> frame-level -ESTALE, the
 * records are NOT applied) and deduplicates frames per (mount, epoch): a
 * frame whose [base_seq, base_seq+count) lies entirely below the mount's
 * next_seq is a replay answered from a small errno ring; an overlapping or
 * gapped frame is -EPROTO.  In a non-replayed v2 frame the guard errnos are
 * the conflict contract: a name occupied by / replaced with a different ino
 * is -ESTALE (never silently 0/EEXIST).  Legacy frames keep the v1 errno
 * semantics.  The full contract is in kernel/WIRE.md "JOURNAL v2". */
#define DTFS_JOURNAL_HDR_BYTES 4U
#define DTFS_JOURNAL_REC_HDR 8U
#define DTFS_JOURNAL_MAX_ITEMS 64U
#define DTFS_JOURNAL_MAX_BYTES (512U * 1024U)
/* JOURNAL v2 frame header fields (request header, not payload). */
#define DTFS_JOURNAL_FLAG_HAS_SEQ (1U << 0)
/* J_SETATTR jflags bit1: body appends be64 expected_generation after the
 * jflags word (body_len = 8 + 40 + 4 + 8); the record is rejected with
 * -ESTALE when the inode's current generation differs. */
#define DTFS_J_SETATTR_FLAG_KEEP_CTIME (1U << 0)
#define DTFS_J_SETATTR_FLAG_GEN (1U << 1)
enum dtfs_journal_type {
 DTFS_J_CREATE = 1,   /* body: {be64 dir, be64 ino, be32 mode, be32 uid, be32 gid, be32 rdev, be32 name_len} + name */
 DTFS_J_UNLINK = 2,   /* body: {be64 dir, be64 exp_ino, be32 flags(1=rmdir), be32 name_len} + name */
 DTFS_J_RENAME = 3,   /* body: {be64 old_dir, be64 new_dir, be64 old_ino, be64 new_ino, be32 flags, be32 old_len, be32 new_len}(44B) + old + new */
 DTFS_J_LINK   = 4,   /* body: {be64 dir, be64 ino, be32 name_len} + name */
 DTFS_J_SETATTR = 5,  /* body: {be64 ino, struct dtfs_setattr} + {be32 jflags}; jflags bit0=keep-ctime, bit1=HAS_EXPECTED_GEN appends {be64 expected_generation} */
 DTFS_J_XATTR_SET = 6,/* body: {be64 ino, be32 nlen, be32 vlen} + name + value */
 DTFS_J_XATTR_RM  = 7,/* body: {be64 ino, be32 nlen} + name */
 DTFS_J_SYMLINK = 8,  /* body: {be64 dir, be64 ino, be32 mode, be32 uid, be32 gid, be32 rdev, be32 name_len, be32 target_len} + name + target */
};
#define DTFS_LOOKUP_REC_BYTES 12U
#define DTFS_LOOKUP_REPLY_BYTES (4U + sizeof(struct dtfs_stat))
#define DTFS_BATCH_MAX_ITEM DTFS_MAX_PAYLOAD
#define DTF1_D_VERSION 1U

enum dtfs_opcode {
 DTFS_AUTH=1, DTFS_GETATTR=2, DTFS_LOOKUP=3, DTFS_READDIR=4,
 DTFS_CREATE=5, DTFS_MKDIR=6, DTFS_OPEN=7, DTFS_CLOSE=8,
 DTFS_READ=9, DTFS_WRITE=10, DTFS_SETATTR=11, DTFS_UNLINK=12,
 DTFS_RMDIR=13, DTFS_RENAME=14, DTFS_LINK=15, DTFS_SYMLINK=16,
 DTFS_READLINK=17, DTFS_FSYNC=18, DTFS_STATFS=19,
 DTFS_XATTR_GET=20, DTFS_XATTR_SET=21, DTFS_XATTR_LIST=22,
 DTFS_XATTR_REMOVE=23, DTFS_FALLOC=24, DTFS_LSEEK=25, DTFS_MKNOD=26,
 DTFS_HEARTBEAT=27, DTFS_ENDMOUNT=28, DTFS_TMPFILE=29, DTFS_CREATE_OPEN=30,
 /* Frozen 2026-11-11: order and values must not change. */
 DTFS_READ_BATCH=31, DTFS_WRITE_BATCH=32, DTFS_CLAIM=33, DTFS_CAPS=34,
 DTFS_META_BATCH=35,
 /* 2026-11-11 A23 追加：36 LOOKUP_OPEN、38 CLONE；37 保留（避让在研项）。 */
 DTFS_LOOKUP_OPEN=36,
 DTFS_CLONE=38,
 /* 2026-11-12 A23: cookie-cursor READDIR.  The legacy READDIR(4) cursor is
  * an index into the name-sorted entry list; any concurrent create/remove
  * between two calls shifts the list and makes the continuation skip
  * entries that were present the whole time.  rustc's crate locator runs
  * such a scan over target/debug/deps while the build mutates it and turns
  * a skipped dependency into a bare E0463 "can't find crate".  This variant
  * resumes after a per-entry cookie that is stable for the entry's whole
  * life (global monotonic creation order), gated by the cap below so an
  * old server keeps the legacy op. */
 DTFS_READDIR_COOKIE=39,
 /* 2026-11-12 perf: coalesced name lookups.  Cold builds pay one LOOKUP RPC
  * per dcache miss (~4e4 per build); overlay/dpkg fan-outs issue many in
  * parallel, so the client coalesces them into one frame like READ_BATCH.
  * Reply carries a per-item errno + stat record. */
 DTFS_LOOKUP_BATCH=40,
 /* 2026-11-12 元数据本地优先：ino 租约 + 元数据日志异步应用。客户端在独占
  * claim 下本地完成命名空间/属性变更，把操作记入 journal 经本 op 批量下发；
  * 服务端按序应用（幂等），仅用于屏障与快照源。 */
 DTFS_INO_LEASE=41,
 DTFS_JOURNAL=42,
 /* 2026-11-16 用户指令（du 缓存/df 真实用量，K-13/K-14）：目录用量查询。
  * 应答 32B {used_bytes,files,age_ms,state,reserved}；请求 flags bit0=REFRESH、
  * bit1=WAIT（size=等待上限 ms）。能力位 CAPS bit9。 */
 DTFS_USAGE=43,
 /* 2026-11-17 PF-4（prd/mount-prefetch.md §7，阶段 2）：mount 元数据预取。
  * 会话期 cursor 分块；目录记录注入端 dentry/inode 缓存（任一块可标 truncated，
  * 截断目录只可丢弃）；随后给出热点文件元组，blob 数据由客户端用普通
  * READ/READ_BATCH 拉取（不新增数据 op）。advisory：失败/超时/取消一律降级，
  * 绝不失败 mount。能力位 CAPS bit10。*/
 DTFS_MOUNT_PREFETCH=44,
 /* 2026-11-18 内核易失快照（prd/kernel-snapshot.md）：单 opcode 多动作，
  * 动作在请求 header 的 flags（be32）。快照只存在于服务端内存注册表，
  * 服务重启/模块卸载即丢失；与 Rust durable snapshot（rpc/checkpoint）
  * 不互操作。能力位 CAPS bit11；未获能力时客户端不得发送。动作与线格式：
  *   CREATE(flags=1): ino=源子树根（仅 DIR/REG；其余 kind 回
  *     EOPNOTSUPP——symlink/FIFO 等没有可捕获的子树）；fh/offset/size=0；
  *     payload=name (1..255B，同目录名规则)。回 24B {be64 root_ino;
  *     be64 created_ns; be32 seq; be32 reserved}。
  *   LIST(flags=2):  ino/fh=0；offset=游标（上次末条 seq，0=从头）；
  *     size=单帧条数上限（0=默认64，上限256）；payload 空。
  *     回 be32 count + be32 flags(bit0=还有更多) + 逐条
  *     {be64 seq; be64 root_ino; be64 created_ns; be32 uid; be32 name_len;
  *      name}。
  *   DELETE(flags=3): ino/fh/offset/size=0；payload=name；幂等（名字不存在
  *     也成功）。回 8B {be32 existed; be32 reserved}。
  *   CLONE(flags=4): ino=目标父目录；fh/offset/size=0；payload=
  *     {be32 snap_name_len; be32 target_len; be64 reserved} + 快照名 +
  *     目标名。把快照子树复制进 live 目录 dst/目标名（文件数据树 O(1)
  *     共享、COW）；目标已存在 EEXIST。回 64B struct dtfs_stat（新根；
  *     ino/kind/nlink 等字段让客户端把新目录项并入本地目录快照）。
  * errno：EINVAL/EEXIST/ENOENT/ENOTDIR/ENOSPC/EBUSY(预算,可重试)/EPERM(DELETE
  * 非创建者非 root)/EROFS(写快照内容或 clone 进快照目录)/EOPNOTSUPP(CREATE
  * 根不是 DIR/REG)/ENOSYS(老服务端)。
  */
 DTFS_SNAPSHOT=45,
 /* 2026-12-02 v0.2 Client-Direct BOS Bypass: metadata/data ordering barrier
  * sent on the split data-plane channel (dtfs-clientd).  Header fields:
  *   ino = target inode (0 = mount-wide); fh = 0; offset = new_size (for
  *   TRUNCATE, else 0); size = 0; flags = DTFS_BARRIER_*; payload_len = 0.
  * Empty reply payload.  Gated by DTFS_CAP_DATA_BARRIER (CAPS bit 19). */
 DTFS_DATA_BARRIER=46,
 /* 2026-12-07 v0.3 governance & POSIX completeness opcodes (frozen):
  *   47 DTFS_QOS_POLICY: fetch/sync mount QoS & quota headroom policy
  *   48 DTFS_LOCK:       distributed flock(2) / POSIX fcntl(F_SETLK/F_GETLK)
  *   49 DTFS_FALLOCATE:  explicit fallocate(2) with full Linux mode bitmask
  *   50 DTFS_ACL_POLICY: fetch/sync prefix ACL rule table for mount */
 DTFS_QOS_POLICY=47,
 DTFS_LOCK=48,
 DTFS_FALLOCATE=49,
 DTFS_ACL_POLICY=50,
};

/* DTFS_SNAPSHOT(45) actions (request header flags), reply shapes and list
 * record layout.  Frozen 2026-11-18 (prd/kernel-snapshot.md). */
#define DTFS_SNAP_CREATE 1U
#define DTFS_SNAP_LIST   2U
#define DTFS_SNAP_DELETE 3U
#define DTFS_SNAP_CLONE  4U
#define DTFS_SNAP_LIST_DEFAULT 64U
#define DTFS_SNAP_LIST_MAX 256U
#define DTFS_SNAP_LIST_MORE (1U << 0)
#define DTFS_SNAP_NAME_MAX 255U
struct dtfs_snap_create_reply {
	__be64 root_ino;
	__be64 created_ns;
	__be32 seq;
	__be32 reserved;
} __packed;
struct dtfs_snap_list_header {
	__be32 count;
	__be32 flags;
} __packed;
struct dtfs_snap_entry {
	__be64 seq;
	__be64 root_ino;
	__be64 created_ns;
	__be32 uid;
	__be32 name_len;
} __packed;
struct dtfs_snap_delete_reply {
	__be32 existed;
	__be32 reserved;
} __packed;
struct dtfs_snap_clone_request {
	__be32 snap_name_len;
	__be32 target_len;
	__be64 reserved;	/* must be zero */
} __packed;
/* CLONE replies with the new root's struct dtfs_stat (64 bytes). */

/* DTFS_MOUNT_PREFETCH(44) request body (48 bytes, big-endian):
 *   be64 cursor;           0 = start a new session cursor
 *   be32 flags;            bit0 = want hot-file metas (client has a landing tier)
 *   be32 max_dirs;         directory budget (0 = client default)
 *   be32 max_entries;      total entry budget (0 = default)
 *   be32 max_meta_bytes;   serialized metadata budget (0 = default)
 *   be32 frame_bytes;      target chunk size (0 = default; server clamps)
 *   be32 max_files;        hot-file count budget (0 = default)
 *   be32 max_file_bytes;   per-file size cap (0 = default)
 *   be32 min_recent_reads; hotness threshold (0 = default)
 *   be64 max_blob_bytes;   total blob budget; 0 = metadata only
 * Reply body:
 *   be64 cursor_next;      0 = done; otherwise pass back on the next request
 *   be64 generation;       tree generation at this chunk
 *   be32 flags;            bit0 = done, bit1 = budget-truncated (stop),
 *                          bit2 = metadata phase complete
 *   be32 n_dirs;
 *   n_dirs x {be64 ino; be32 flags(bit0 = truncated); be32 n_entries;
 *             n_entries x {struct dtfs_stat (64B); be16 name_len; name}}
 *   be32 n_hot;
 *   n_hot x {be64 ino; be64 size; be64 mtime_ns; be32 recent}
 * Each reply is one frame and never splits a directory record; a single
 * directory record is capped server-side (excess entries mark it truncated).
 * Blob bytes travel on the ordinary READ path (offsets already carry the
 * contiguous-prefix contract). */
#define DTFS_PREFETCH_REQ_BYTES 48U
#define DTFS_PREFETCH_HOT_BYTES 28U

/* DTFS_AUTH(1) request header slots (kernel/WIRE.md "帧与认证"):
 *   ino = mount_id; offset = mount owner pidns inum; flags = owner tgid (D9);
 *   size = mounting uid in the server's init_user_ns (be64, 0 = root or
 *   unknown).  Every pre-2026-11-18 client sends 0 here, so the historical
 *   "connection identity is root" behaviour is the default; old servers
 *   ignore the slot.  The server records it as the per-connection identity
 *   used by per-uid decisions (mount-prefetch directory authorization,
 *   QA-001 B13-C3). */

/* DTFS_READ(9) / DTFS_READ_BATCH(31) request header flags.
 * bit0 DTFS_READ_FLAG_NOHEAT: the frame only warms page cache for the mount
 * prefetch (or an equivalent background readahead) and must not count into
 * the hot-file sketch -- "prefetch must not heat itself" (QA-001 B13-C5).
 * Bit0 clear is the historical behaviour (count).  Old servers ignore the
 * field entirely, and a new server treats every unflagged frame exactly as
 * before, so the addition is backward compatible in both directions. */
#define DTFS_READ_FLAG_NOHEAT (1U << 0)

/* DTFS_CLAIM request flags (request header flags field). */
#define DTFS_CLAIM_EXCLUSIVE (1U << 0)
/* DTFS_CLAIM reply granted_flags. */
#define DTFS_CLAIM_GRANTED_EXCLUSIVE (1U << 0)
/* DTFS_CAPS client_caps / granted_caps bits. */
#define DTFS_CAP_DATA_CHANNEL (1U << 0)
#define DTFS_CAP_PIPELINING (1U << 1)
#define DTFS_CAP_BATCH (1U << 2)
#define DTFS_CAP_META_BATCH (1U << 3)
#define DTFS_CAP_LOOKUP_OPEN (1U << 4)
#define DTFS_CAP_CLONE (1U << 5)
#define DTFS_CAP_READDIR_COOKIE (1U << 6)
#define DTFS_CAP_LOOKUP_BATCH (1U << 7)
#define DTFS_CAP_LOCAL_META (1U << 8)
#define DTFS_CAP_USAGE (1U << 9)
/* PF-4: DTFS_MOUNT_PREFETCH(44) is available (advisory; skip when clear). */
#define DTFS_CAP_MOUNT_PREFETCH (1U << 10)
/* 2026-11-18: volatile kernel-side SNAPSHOT(45) registry is available. */
#define DTFS_CAP_SNAPSHOT (1U << 11)
/* 2026-11-18 (G11 W1 / H28): JOURNAL(42) v2 frame generation — the frame
 * header carries (claim epoch, base seq) and the server rejects frames from
 * a superseded claim generation and deduplicates replays.  Required before a
 * non-exclusive mount may use the local journal (the multi-writer conflict
 * errno contract rides the same capability). */
#define DTFS_CAP_JOURNAL_V2 (1U << 12)
/* Coordinated with the server lane: the server accepts JOURNAL frames of up
 * to DTFS_JOURNAL_BIG_ITEMS records (payload-bound) instead of the legacy
 * 64.  The client asks for this bit and only exceeds 64 when granted. */
#define DTFS_CAP_JOURNAL_BIG (1U << 13)
#define DTFS_JOURNAL_BIG_ITEMS 128U
/* 2026-11-19: META_BATCH(35) accepts UNLINK(12)/RMDIR(13) items (parent ino
 * in the item slot, name in the bodies section) with strict in-frame
 * ordering and per-item errno.  Additive feature bit: a client gates the
 * batch-unlink routing on this grant and falls back to single UNLINK frames
 * when it is absent (old servers ignore the request bit and never grant it;
 * old clients ignore unknown granted bits). */
#define DTFS_CAP_META_UNLINK (1U << 14)
/* 2026-11-20 D01-C5 (product hardening) + 2026-12-03 v0.3 coherence:
 * Bit 15 gates two additive extensions; without the grant the client keeps
 * the unversioned frames:
 *   - GETATTR(2) request flags=DTFS_GETATTR_FLAG_GEN: reply is stat + be64
 *     content generation (the per-inode mutation counter J_SETATTR's
 *     expected_generation guard already uses), letting a client capture
 *     the version its hash covers and allowing shared-mode coherence to
 *     detect same-size/same-mtime remote overwrites.
 *   - SETXATTR(21) request header flags bit31
 *     DTFS_XATTR_SET_FLAG_EXPECT_GEN: request header `offset` carries the
 *     expected content generation; the server rejects the set with -EAGAIN
 *     when the inode's current generation differs (fail-closed).  Valid
 *     only for the configured digest xattr name (others are -EINVAL).
 * Old servers ignore unknown request bits and would store without the
 * check, so the client only sends the flag when this bit is granted. */
#define DTFS_CAP_DIGEST_VER (1U << 15)
/* GETATTR(2) request flags:
 *   0 = stat (64B)
 *   1 = stat + be64 allocated blocks (72B)
 *   2 = stat + be64 content generation (72B)
 *   3 = stat + be64 allocated blocks + be64 content generation (80B) */
#define DTFS_GETATTR_FLAG_BLOCKS 1U
#define DTFS_GETATTR_FLAG_GEN    2U
#define DTFS_GETATTR_FLAG_BOTH   (DTFS_GETATTR_FLAG_BLOCKS | DTFS_GETATTR_FLAG_GEN)
/* SETXATTR(21) request header flags bit: expected generation in `offset`. */
#define DTFS_XATTR_SET_FLAG_EXPECT_GEN (1U << 31)

/* 2026-11-20 W2 write-frame geometry: the server's per-connection receive
 * buffer and inbound frame validation accept WRITE(10)/WRITE_BATCH(32)
 * payloads up to DTFS_WRITE_FRAME_MAX (4 MiB) instead of the frozen 1 MiB
 * control-frame limit.  Purely additive and negotiated: the client asks for
 * this bit in CAPS(34) and may exceed DTFS_MAX_PAYLOAD on write frames only
 * after the server grants it; an old server never grants it (and closes the
 * connection when it receives an oversize frame as a bad frame), so a client
 * that does not see the grant keeps 1 MiB frames.  Old clients never send
 * more than 1 MiB, so a new server sees no change from them.  Every other
 * frame (READ replies, READ_BATCH, metadata ops, batches of non-write items)
 * stays bounded by DTFS_MAX_PAYLOAD in both directions.  The per-mount
 * client knob is `writeback_frame_bytes` (mount option and module default,
 * clamped to [DTFS_MAX_PAYLOAD, DTFS_WRITE_FRAME_MAX]); the A10 write-lane
 * analysis (reports/dtfs-dev-drive-20261118/a10-c1-write-path-analysis.md
 * §3/§6) is the rationale: frame geometry x in-flight depth / per-frame RTT
 * is the drain-rate lever. */
#define DTFS_CAP_WRITE_FRAME_4M (1U << 16)
#define DTFS_WRITE_FRAME_MAX (4U * 1024U * 1024U)
/* 2026-11-27 0.1.5: WRITE(10)/WRITE_BATCH(32) request header flags may carry
 * mtime policy so delayed writeback never clobbers client `utimensat` or
 * write-time timestamps:
 *   - 0 (default / legacy): stamp server `now_ns()` on mtime & ctime.
 *   - DTFS_WRITE_FLAG_KEEP_MTIME (bit 30): keep server mtime_ns/ctime_ns
 *     unchanged (still increments generation and drops digest xattr).
 *   - DTFS_WRITE_FLAG_SET_MTIME  (bit 31): set server mtime_ns = req->size
 *     (and ctime_ns = max(ctime_ns, req->size)); req->size must be nonzero.
 * High bits 30..31 are used so legacy O_* open flags that old callers leave in
 * req->flags never collide with write mtime policy bits. */
#define DTFS_CAP_WRITE_MTIME (1U << 17)
#define DTFS_WRITE_FLAG_KEEP_MTIME (1U << 30)
#define DTFS_WRITE_FLAG_SET_MTIME (1U << 31)
#define DTFS_WRITE_FLAG_MTIME_MASK (DTFS_WRITE_FLAG_KEEP_MTIME | DTFS_WRITE_FLAG_SET_MTIME)

/* 2026-12-02 v0.2 Client-Direct BOS Bypass (split data-plane channel):
 *   - DTFS_CAP_STATELESS_DATA (bit 18): data channel accepts fh=0 on
 *     READ(9)/READ_BATCH(31)/WRITE(10)/WRITE_BATCH(32) without server OPEN.
 *   - DTFS_CAP_DATA_BARRIER (bit 19): data channel implements
 *     DTFS_DATA_BARRIER(46) for metadata/data ordering barriers.
 *   - DTFS_CAP_DATA_BARRIER_SIZE (bit 20): DTFS_DATA_BARRIER(46) supports
 *     DTFS_BARRIER_PENDING_SIZE(5), returning 16B {be64 pending_size,
 *     be64 flags} so cold inode instantiation never caches stale server size=0. */
#define DTFS_CAP_STATELESS_DATA (1U << 18)
#define DTFS_CAP_DATA_BARRIER (1U << 19)
#define DTFS_CAP_DATA_BARRIER_SIZE (1U << 20)
/* 2026-12-03 O6: fresh brand-new 0-byte inode write flag (skips server RMW
 * GetReadPlanBatch on first write covering [0..i_size) of a freshly created file). */
#define DTFS_CAP_WRITE_FRESH (1U << 21)
/* 2026-12-07 v0.3 governance & POSIX completeness capabilities (frozen): */
#define DTFS_CAP_QOS_POLICY (1U << 22)
#define DTFS_CAP_DIST_LOCK (1U << 23)
#define DTFS_CAP_FALLOCATE (1U << 24)
#define DTFS_CAP_PREFIX_ACL (1U << 25)
/* CLONE(38) can compare both EOFs under the same locks as publication. */
#define DTFS_CAP_CLONE_EXPECT_SIZE (1U << 26)
/* RENAME(14) can return the whiteout number in the mutation reply. */
#define DTFS_CAP_WHITEOUT_INO (1U << 27)
#define DTFS_RENAME_WANT_WHITEOUT_INO (1U << 30)
#define DTFS_WRITE_FLAG_FRESH_INODE (1U << 29)
/* DTFS_DATA_BARRIER(46) request header flags. */
#define DTFS_BARRIER_FLUSH 1U
#define DTFS_BARRIER_TRUNCATE 2U
#define DTFS_BARRIER_DISCARD 3U
#define DTFS_BARRIER_INVALIDATE 4U
#define DTFS_BARRIER_PENDING_SIZE 5U
#define DTFS_PENDING_FLAG_RECENT_COMMIT (1ULL << 0)

/* DTFS_USAGE(43) request flags. */
#define DTFS_USAGE_REFRESH (1U << 0)	/* enqueue a background recompute */
#define DTFS_USAGE_WAIT (1U << 1)	/* request.size = max wait ms for a new value */

/* DTFS_USAGE(43) reply state.  upload_lag is client-side only; the server
 * never emits it. */
#define DTFS_USAGE_NORMAL 0U
#define DTFS_USAGE_WARMING 1U	/* no value yet; first compute is queued */
#define DTFS_USAGE_STALE 2U	/* value older than the TTL, refresh pending */
#define DTFS_USAGE_DEGRADED 3U	/* last compute failed; value kept */
#define DTFS_USAGE_UPLOAD_LAG 4U
/* Client-page-pool pressure: writers wait in dtfs_budget_wait instead of
 * failing (K-09 semantics; 25.25 evidence 2026-11-16: 8 GiB shared pool
 * exhausted by a co-tenant mount, a 32 GiB unique write waited 651.6 s and
 * was stopped by the stall criterion).  Client-side only; servers never
 * emit this state. */
#define DTFS_USAGE_BUDGET_WAIT 5U

/* Server usage-cache TTL: the user ruling allows minute-level error. */
#define DTFS_USAGE_TTL_MS 60000U

struct dtfs_usage_reply {
	__be64 used_bytes;
	__be64 files;
	__be64 age_ms;
	__be32 state;
	__be32 reserved;
} __packed;

struct dtfs_request {
 __be32 magic; __be16 version, opcode;
 __be64 request_id, ino, fh, offset, size;
 __be32 flags, payload_len;
} __packed;
struct dtfs_response {
 __be32 magic; __be16 version, opcode; __be64 request_id;
 __be32 error, payload_len;
} __packed;
struct dtfs_stat {
 __be64 ino, size, atime_ns, mtime_ns, ctime_ns;
 __be32 mode, uid, gid, nlink, kind, rdev;
} __packed;
struct dtfs_setattr {
 __be32 valid, mode, uid, gid;
 __be64 size, atime_ns, mtime_ns;
} __packed;

/* Opcode 31/32 batch payloads. */
struct dtfs_batch_header {
 __be32 count;
} __packed;
struct dtfs_batch_item {
 __be64 ino, fh, offset;
 __be32 size;
} __packed;
struct dtfs_batch_reply {
 __be32 errno, length; /* READ: bytes following; WRITE: bytes written */
} __packed;

/* Opcode 33 claim reply (request uses header ino/flags, empty payload). */
struct dtfs_claim_reply {
 __be64 epoch;
 __be32 lease_secs, granted_flags;
} __packed;

/* Opcode 35 metadata batch item (56 bytes, packed).  `flags` bit0 makes
 * `fh` a batch-local slot reference fh=(1<<63)|slot pointing at an earlier
 * successful CREATE_OPEN(30) item; `body_off/body_len` index the bodies
 * section that follows the item array.  Reply: be32 count then per item
 * {be32 errno, be32 len, payload}. */
struct dtfs_meta_item {
 __u8 opcode;
 __u8 flags;
 __be16 reserved;
 __be32 reserved2;
 __be64 ino, fh, offset, size;
 __be32 op_flags;
 __be32 body_len;
 __be32 body_off;
 __be32 reserved3;
} __packed;

/* Opcode 38 CLONE (whole-file reflink) request payload.  Source inode and
 * handle travel in the request header (ino/fh). With flags=0, offset and
 * size must be zero. With DTFS_CLONE_EXPECT_SIZE, size is the expected
 * source EOF and offset is the expected prior destination EOF.
 * A mismatch returns -EAGAIN before either inode changes.
 * The flag requires DTFS_CAP_CLONE_EXPECT_SIZE. The reply is empty. The
 * destination handle must be writable (an O_RDONLY dst handle is EBADF,
 * exactly like WRITE(10)) and the destination must not hold data (EBUSY).
 * Full errno contract: kernel/WIRE.md "CLONE errno 契约". */
#define DTFS_CLONE_EXPECT_SIZE (1U << 0)
struct dtfs_clone_request {
 __be64 dst_ino, dst_fh;
} __packed;

/* Opcode 34 capability negotiation. */
struct dtfs_caps_request {
 __be32 client_caps;
 __be32 data_min; /* DTF1-D min version, 0 when no data channel is offered */
 __be32 data_max; /* DTF1-D max version */
 __be32 reserved; /* must be zero */
} __packed;
struct dtfs_caps_reply {
 __be32 granted_caps;
 __be32 data_proto; /* 0 = control-only; DTF1_D_VERSION for DTF1-D */
 __be32 data_inflight; /* max pipelined requests per data connection */
 __be32 data_ip; /* IPv4 address, network byte order */
 __be16 data_port;
 __be16 reserved; /* must be zero */
 __u8 data_token[32];
 __be32 token_ttl_secs;
} __packed;

/* ---- v0.3 governance, lock, fallocate & prefix ACL wire contracts ---- */

/* DTFS_QOS_POLICY(47): flags=0 get policy, flags=1 set policy.
 * All bandwidth fields are strictly in BYTES/sec (never bits/sec). */
#define DTFS_QOS_FLAG_GET 0U
#define DTFS_QOS_FLAG_SET 1U
struct dtfs_qos_policy_wire {
 __be64 read_iops;
 __be64 write_iops;
 __be64 meta_iops;
 __be64 read_bytes_per_sec;
 __be64 write_bytes_per_sec;
 __be64 quota_bytes;
 __be64 quota_used_bytes;
 __be64 quota_inodes;
 __be64 quota_used_inodes;
 __be32 max_handles;
 __be32 reserved;
} __packed;

/* DTFS_LOCK(48): distributed flock(2) and POSIX fcntl(F_GETLK/F_SETLK/F_SETLKW). */
#define DTFS_LOCK_OP_SETLK   1U
#define DTFS_LOCK_OP_SETLKW  2U
#define DTFS_LOCK_OP_GETLK   3U
#define DTFS_LOCK_OP_FLOCK   4U
#define DTFS_LOCK_TYPE_RD    1U
#define DTFS_LOCK_TYPE_WR    2U
#define DTFS_LOCK_TYPE_UN    3U
#define DTFS_LOCK_F_NONBLOCK (1U << 0)
/* Opt in to Linux flock conversion semantics. On a conflicting upgrade
 * -EALREADY means the old shared lock was dropped, with no new grant.
 * Clients mirror that release locally and report EAGAIN or keep waiting. */
#define DTFS_LOCK_F_REPORT_CONVERSION (1U << 1)
struct dtfs_lock_request {
 __be64 owner;
 __be64 start;
 __be64 len;              /* 0 = to EOF */
 __be32 op;
 __be32 type;
 __be32 pid;
 __be32 flags;
} __packed;
struct dtfs_lock_reply {
 __be64 start;
 __be64 len;
 __be32 type;             /* DTFS_LOCK_TYPE_UN = no conflict */
 __be32 pid;
} __packed;

/* DTFS_ACL_POLICY(50): longest-prefix ACL rule table (max 1024 rules). */
#define DTFS_ACL_FLAG_GET      0U
#define DTFS_ACL_FLAG_SET      1U
#define DTFS_ACL_MODE_OFF      0U
#define DTFS_ACL_MODE_ENFORCE  1U
#define DTFS_ACL_MODE_AUDIT    2U
#define DTFS_ACL_EFFECT_DENY   0U
#define DTFS_ACL_EFFECT_ALLOW  1U
#define DTFS_ACL_PERM_READ     (1U << 0)
#define DTFS_ACL_PERM_WRITE    (1U << 1)
#define DTFS_ACL_PERM_CREATE   (1U << 2)
#define DTFS_ACL_PERM_DELETE   (1U << 3)
#define DTFS_ACL_PERM_LIST     (1U << 4)
#define DTFS_ACL_PERM_TRAVERSE (1U << 5)
#define DTFS_ACL_PERM_ADMIN    (1U << 6)
#define DTFS_ACL_PERM_ALL      0x7FU
#define DTFS_ACL_ANY_ID        0xFFFFFFFFU
#define DTFS_ACL_MAX_RULES     1024U
#define DTFS_ACL_PREFIX_MAX    256U
struct dtfs_acl_policy_hdr {
 __be32 mode;
 __be32 default_effect;
 __be32 rule_count;
 __be32 reserved;
} __packed;
struct dtfs_acl_rule_wire {
 __be32 uid;
 __be32 gid;
 __be32 perm_mask;
 __be32 effect;
 __be32 priority;
 __be32 prefix_len;
 /* followed by prefix[prefix_len] */
} __packed;

/* Per-inode write generation stride: 2^24 yields 2^40 (1.09T) incarnations
 * before 64-bit wraparound (vs 16.77M with the old 2^40 stride). */
#define DTFS_WRITE_GEN_STRIDE_BITS 24U
#define DTFS_WRITE_GEN_STRIDE      (1ULL << DTFS_WRITE_GEN_STRIDE_BITS)

/* Standard user.sha256 xattr format: 64-byte lowercase ASCII hex (FUSE v2 parity). */
#define DTFS_SHA256_RAW_BYTES 32U
#define DTFS_SHA256_HEX_BYTES 64U

static inline void dtfs_sha256_to_hex(const __u8 raw[DTFS_SHA256_RAW_BYTES],
				      char hex[DTFS_SHA256_HEX_BYTES])
{
 static const char digits[16] = "0123456789abcdef";
 unsigned int i;

 for (i = 0; i < DTFS_SHA256_RAW_BYTES; i++) {
  hex[i * 2] = digits[(raw[i] >> 4) & 0xf];
  hex[i * 2 + 1] = digits[raw[i] & 0xf];
 }
}

static inline int dtfs_hex_nibble(char c)
{
 if (c >= '0' && c <= '9')
  return c - '0';
 if (c >= 'a' && c <= 'f')
  return c - 'a' + 10;
 if (c >= 'A' && c <= 'F')
  return c - 'A' + 10;
 return -1;
}

static inline int dtfs_sha256_from_hex(const char hex[DTFS_SHA256_HEX_BYTES],
				       __u8 raw[DTFS_SHA256_RAW_BYTES])
{
 unsigned int i;

 for (i = 0; i < DTFS_SHA256_RAW_BYTES; i++) {
  int hi = dtfs_hex_nibble(hex[i * 2]);
  int lo = dtfs_hex_nibble(hex[i * 2 + 1]);

  if (hi < 0 || lo < 0)
   return -1;
  raw[i] = (__u8)((hi << 4) | lo);
 }
 return 0;
}

/* Pure integer GCRA (Generic Cell Rate Algorithm) limiter.
 * Units are caller-chosen (1 for IOPS, bytes for bytes/sec — never * 8). */
struct dtfs_gcra {
 __u64 tat_ns;
 __u64 rate_per_sec;
 __u64 burst_units;
};

static inline __u64 dtfs_u64_div(__u64 num, __u64 den)
{
#ifdef __KERNEL__
 return div64_u64(num, den);
#else
 return num / den;
#endif
}

static inline void dtfs_gcra_init(struct dtfs_gcra *g, __u64 rate_per_sec,
				  __u64 burst_units)
{
 g->tat_ns = 0;
 g->rate_per_sec = rate_per_sec;
 g->burst_units = burst_units;
}

/* Returns true if admitted (updating g->tat_ns); false with *wait_ns_out > 0
 * when the caller must sleep before retrying. */
static inline bool dtfs_gcra_check_ns(struct dtfs_gcra *g, __u64 now_ns,
				      __u64 units, __u64 *wait_ns_out)
{
 __u64 rate = g->rate_per_sec;
 __u64 burst = g->burst_units;
 __u64 cost_ns, burst_ns, tat, allow_at;

 if (wait_ns_out)
  *wait_ns_out = 0;
 if (!rate || !units)
  return true;
 if (burst < units)
  burst = units;
 /* Compute (units * 1e9) / rate without 64-bit overflow. */
 if (units > (~0ULL) / 1000000000ULL)
  cost_ns = dtfs_u64_div(units, rate) * 1000000000ULL;
 else
  cost_ns = dtfs_u64_div(units * 1000000000ULL, rate);
 if (!cost_ns)
  cost_ns = 1;
 if (burst > (~0ULL) / 1000000000ULL)
  burst_ns = dtfs_u64_div(burst, rate) * 1000000000ULL;
 else
  burst_ns = dtfs_u64_div(burst * 1000000000ULL, rate);
 if (burst_ns < cost_ns)
  burst_ns = cost_ns;
 tat = g->tat_ns < now_ns ? now_ns : g->tat_ns;
 allow_at = (tat + cost_ns > burst_ns) ? (tat + cost_ns - burst_ns) : 0;
 if (now_ns < allow_at) {
  if (wait_ns_out)
   *wait_ns_out = allow_at - now_ns;
  return false;
 }
 g->tat_ns = tat + cost_ns;
 return true;
}

/* Shared longest-prefix + priority + Deny-Wins ACL matcher. */
struct dtfs_acl_rule_pod {
 __u32 uid;        /* DTFS_ACL_ANY_ID = wildcard */
 __u32 gid;        /* DTFS_ACL_ANY_ID = wildcard */
 __u32 perm_mask;  /* DTFS_ACL_PERM_* */
 __u32 effect;     /* DTFS_ACL_EFFECT_{DENY,ALLOW} */
 __u32 priority;
 __u16 prefix_len;
 __u16 reserved;
 char prefix[DTFS_ACL_PREFIX_MAX];
};

static inline bool dtfs_acl_prefix_matches(const char *prefix, __u16 plen,
					   const char *path, size_t path_len)
{
 if (!plen)
  return true;
 if (plen == 1 && prefix[0] == '/')
  return path_len >= 1 && path[0] == '/';
 if (path_len < plen)
  return false;
 if (memcmp(path, prefix, plen) != 0)
  return false;
 if (path_len == plen)
  return true;
 return path[plen] == '/' || prefix[plen - 1] == '/';
}

/* Evaluate longest-prefix ACL rules.  Returns true if allowed, false if denied. */
static inline bool dtfs_acl_eval_rules(const struct dtfs_acl_rule_pod *rules,
				       __u32 count, __u32 default_effect,
				       const char *path, size_t path_len,
				       __u32 uid, __u32 gid, __u32 need_perm)
{
 bool matched = false;
 __u16 best_len = 0;
 __u32 best_prio = 0;
 __u32 best_effect = default_effect;
 __u32 i;

 if (!path || !path_len)
  return default_effect == DTFS_ACL_EFFECT_ALLOW;
 for (i = 0; i < count; i++) {
  const struct dtfs_acl_rule_pod *r = &rules[i];

  if (r->uid != DTFS_ACL_ANY_ID && r->uid != uid)
   continue;
  if (r->gid != DTFS_ACL_ANY_ID && r->gid != gid)
   continue;
  if ((r->perm_mask & need_perm) != need_perm)
   continue;
  if (!dtfs_acl_prefix_matches(r->prefix, r->prefix_len, path, path_len))
   continue;
  if (!matched || r->prefix_len > best_len ||
      (r->prefix_len == best_len && r->priority > best_prio) ||
      (r->prefix_len == best_len && r->priority == best_prio &&
       r->effect == DTFS_ACL_EFFECT_DENY)) {
   matched = true;
   best_len = r->prefix_len;
   best_prio = r->priority;
   best_effect = r->effect;
  }
 }
 return best_effect == DTFS_ACL_EFFECT_ALLOW;
}

static inline bool dtfs_path_is_csidata_reserved(const char *path, size_t len)
{
 if (!path || !len)
  return false;
 if (len == 9 && memcmp(path, "/.csidata", 9) == 0)
  return true;
 if (len > 9 && memcmp(path, "/.csidata/", 10) == 0)
  return true;
 return false;
}

/* ---- Userspace IOCTL ABI for dtfs.ko hard limits, quota & prefix ACLs ---- */
#define DTFS_IOCTL_MAGIC 'D'

struct dtfs_ioctl_limits {
 __u64 max_dirty_bytes;
 __u64 max_inflight_bytes;
 __u64 max_cached_inodes;
 __u64 max_cached_dentries;
 __u64 cache_disk_bytes;
 __u64 read_iops;
 __u64 write_iops;
 __u64 meta_iops;
 __u64 read_bytes_per_sec;
 __u64 write_bytes_per_sec;
 __u64 quota_bytes;
 __u64 quota_inodes;
 __u32 max_inflight_rpcs;
 __u32 max_open_files;
 __u32 dirty_admit_ms;
 __u32 acl_mode;
 __u32 acl_default;
 __u32 reserved;
};

struct dtfs_ioctl_quota {
 __u64 quota_bytes;
 __u64 used_bytes;
 __u64 quota_inodes;
 __u64 used_inodes;
 __u64 dirty_bytes;
 __u64 wb_terminal_errors;
 __u32 open_files;
 __u32 inflight_rpcs;
};

struct dtfs_ioctl_acl_table {
 __u32 mode;
 __u32 default_effect;
 __u32 rule_count;
 __u32 reserved;
 struct dtfs_acl_rule_pod rules[];
};

#define DTFS_IOCTL_GET_LIMITS    _IOR(DTFS_IOCTL_MAGIC, 1, struct dtfs_ioctl_limits)
#define DTFS_IOCTL_SET_LIMITS    _IOW(DTFS_IOCTL_MAGIC, 2, struct dtfs_ioctl_limits)
#define DTFS_IOCTL_GET_QUOTA     _IOR(DTFS_IOCTL_MAGIC, 3, struct dtfs_ioctl_quota)
#define DTFS_IOCTL_SET_ACL_RULES _IOW(DTFS_IOCTL_MAGIC, 4, struct dtfs_ioctl_acl_table)

static inline void dtf1_proto_build_asserts(void)
{
 BUILD_BUG_ON(DTFS_MAGIC != 0x44544631U);
 BUILD_BUG_ON(DTFS_VERSION != 1U);
 BUILD_BUG_ON(DTFS_OPCODE_MAX != DTFS_ACL_POLICY);
 BUILD_BUG_ON(DTFS_DATA_BARRIER != 46U);
 BUILD_BUG_ON(DTFS_QOS_POLICY != 47U);
 BUILD_BUG_ON(DTFS_LOCK != 48U);
 BUILD_BUG_ON(DTFS_FALLOCATE != 49U);
 BUILD_BUG_ON(DTFS_ACL_POLICY != 50U);
 BUILD_BUG_ON(DTFS_WRITE_GEN_STRIDE != (1ULL << 24));
 BUILD_BUG_ON(DTFS_SHA256_HEX_BYTES != 64U);
 BUILD_BUG_ON(DTFS_CAP_DIGEST_VER != (1U << 15));
 BUILD_BUG_ON(DTFS_GETATTR_FLAG_BLOCKS != 1U);
 BUILD_BUG_ON(DTFS_GETATTR_FLAG_GEN != 2U);
 BUILD_BUG_ON(DTFS_GETATTR_FLAG_BOTH != 3U);
 BUILD_BUG_ON(DTFS_CAP_STATELESS_DATA != (1U << 18));
 BUILD_BUG_ON(DTFS_CAP_DATA_BARRIER != (1U << 19));
 BUILD_BUG_ON(DTFS_CAP_DATA_BARRIER_SIZE != (1U << 20));
 BUILD_BUG_ON(DTFS_CAP_WRITE_FRESH != (1U << 21));
 BUILD_BUG_ON(DTFS_CAP_QOS_POLICY != (1U << 22));
 BUILD_BUG_ON(DTFS_CAP_DIST_LOCK != (1U << 23));
 BUILD_BUG_ON(DTFS_CAP_FALLOCATE != (1U << 24));
 BUILD_BUG_ON(DTFS_CAP_PREFIX_ACL != (1U << 25));
 BUILD_BUG_ON(DTFS_CAP_CLONE_EXPECT_SIZE != (1U << 26));
 BUILD_BUG_ON(DTFS_CAP_WHITEOUT_INO != (1U << 27));
 BUILD_BUG_ON(DTFS_WRITE_FLAG_FRESH_INODE != (1U << 29));
 BUILD_BUG_ON(DTFS_BARRIER_FLUSH != 1U || DTFS_BARRIER_TRUNCATE != 2U ||
              DTFS_BARRIER_DISCARD != 3U || DTFS_BARRIER_INVALIDATE != 4U ||
              DTFS_BARRIER_PENDING_SIZE != 5U);
 BUILD_BUG_ON(DTFS_BATCH_MAX_ITEMS != 32U);
 BUILD_BUG_ON(DTFS_MAX_PAYLOAD != (1024U * 1024U));

 BUILD_BUG_ON(sizeof(struct dtfs_request) != 56);
 BUILD_BUG_ON(sizeof(struct dtfs_response) != 24);
 BUILD_BUG_ON(sizeof(struct dtfs_stat) != 64);
 BUILD_BUG_ON(sizeof(struct dtfs_setattr) != 40);
 BUILD_BUG_ON(sizeof(struct dtfs_batch_header) != 4);
 BUILD_BUG_ON(sizeof(struct dtfs_batch_item) != 28);
 BUILD_BUG_ON(sizeof(struct dtfs_batch_reply) != 8);
 BUILD_BUG_ON(sizeof(struct dtfs_claim_reply) != 16);
 BUILD_BUG_ON(sizeof(struct dtfs_caps_request) != 16);
 BUILD_BUG_ON(sizeof(struct dtfs_caps_reply) != 56);
 BUILD_BUG_ON(sizeof(struct dtfs_meta_item) != 56);
 BUILD_BUG_ON(sizeof(struct dtfs_clone_request) != 16);
 BUILD_BUG_ON(sizeof(struct dtfs_snap_create_reply) != 24);
 BUILD_BUG_ON(sizeof(struct dtfs_snap_list_header) != 8);
 BUILD_BUG_ON(sizeof(struct dtfs_snap_entry) != 32);
 BUILD_BUG_ON(sizeof(struct dtfs_snap_delete_reply) != 8);
 BUILD_BUG_ON(sizeof(struct dtfs_snap_clone_request) != 16);
 BUILD_BUG_ON(sizeof(struct dtfs_qos_policy_wire) != 80);
 BUILD_BUG_ON(sizeof(struct dtfs_lock_request) != 40);
 BUILD_BUG_ON(sizeof(struct dtfs_lock_reply) != 24);
 BUILD_BUG_ON(sizeof(struct dtfs_acl_policy_hdr) != 16);
 BUILD_BUG_ON(sizeof(struct dtfs_acl_rule_wire) != 24);

 BUILD_BUG_ON(offsetof(struct dtfs_request, payload_len) != 52);
 BUILD_BUG_ON(offsetof(struct dtfs_response, error) != 16);
 BUILD_BUG_ON(offsetof(struct dtfs_batch_reply, length) != 4);
 BUILD_BUG_ON(offsetof(struct dtfs_caps_reply, data_token) != 20);
 BUILD_BUG_ON(offsetof(struct dtfs_caps_reply, token_ttl_secs) != 52);
}

#endif /* DTF1_PROTO_H */
