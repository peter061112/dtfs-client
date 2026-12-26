/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef DTFS_H
#define DTFS_H
#include <linux/fs.h>
#include <linux/net.h>
#include <linux/in.h>
#include <linux/semaphore.h>
#include <linux/mutex.h>
#include <linux/atomic.h>
#include <linux/refcount.h>
#include <linux/workqueue.h>
#include <linux/spinlock.h>
#include <linux/list.h>
#include <linux/rbtree.h>
#include <linux/completion.h>
#include <linux/jiffies.h>
#include <linux/wait.h>
#include <linux/xarray.h>
#include <linux/kobject.h>
#include <linux/rcupdate.h>
#include "dtf1_proto.h"
#include "dtfs_cache_disk.h"
#include "dtfs_local_transport.h"

#define DTFS_MAX_CACHED_INODES_DEFAULT   131072ULL
#define DTFS_MAX_CACHED_DENTRIES_DEFAULT 262144ULL
#define DTFS_MAX_OPEN_FILES_DEFAULT      65536U
#define DTFS_DIRTY_ADMIT_MS_DEFAULT      5000U
#define DTFS_JOURNAL_ADMIT_MS_DEFAULT    30000U
#define DTFS_WB_CAP_RETRIES_MAX          3U
#define DTFS_DISK_SHARDS                 256U

struct dtfs_acl_table {
 struct rcu_head rcu;
 u32 mode;
 u32 default_effect;
 u32 count;
 struct dtfs_acl_rule_pod rules[];
};

#define DTFS_TIMEOUT (30 * HZ)
#define DTFS_MAX_SLOTS 64U
/* Defaults sized for the UC-031 performance profile (C12); all are mount
 * options and fully accounted inside cache_bytes. */
#define DTFS_SOCK_BUF_DEFAULT (4U * 1024U * 1024U)
/* G11 W6: preferred floor for socket buffers (one full 1 MiB frame plus
 * headroom); the cap fitter trims the node caches before going below it. */
#define DTFS_SOCK_BUF_PREF (1U * 1024U * 1024U)
#define DTFS_SOCK_BUF_MIN (64U * 1024U)
#define DTFS_SOCK_BUF_MAX (16U * 1024U * 1024U)
#define DTFS_SOCK_OVERHEAD (64U * 1024U)
#define DTFS_DIRTY_AGE_MS_DEFAULT 1000U
#define DTFS_DIRTY_AGE_MS_MIN 100U
#define DTFS_DIRTY_AGE_MS_MAX 10000U
/* A4 hard line: the client must stay well inside the server 30 s dirty-age
 * rejection line; crossing this only logs (backpressure is not an I/O error). */
#define DTFS_DIRTY_HARD_LINE_MS 10000U
/* The mount must keep at least this much page cache after paying for the
 * transport buffers; a mount that just clears the fixed cost starves the page
 * budget and blocks every new page forever. */
#define DTFS_MIN_PAGE_BUDGET (4ULL * 1024ULL * 1024ULL)
/* Pressure strategy (2026-11-11 revision): budget pressure is waited out,
 * never failed.  Admission reclaims and sleeps interruptibly while
 * writeback/eviction returns budget, and every release wakes the waiters, so
 * a pressured syscall proceeds the moment any byte comes back.  Only after
 * pressure_wait_ms (default 120 s; 60-300 s recommended) does a charge with
 * an errno channel fall back to -EBUSY; an inode charge is force-charged
 * (alloc_inode has no errno channel and must never turn pressure into
 * ENOMEM). */
#define DTFS_PRESSURE_WAIT_MS_DEFAULT 120000U
#define DTFS_PRESSURE_WAIT_MS_MIN 1000U
#define DTFS_PRESSURE_WAIT_MS_MAX 600000U
#define DTFS_PRESSURE_LOG_AFTER_MS 2000U
#define DTFS_PRESSURE_LOG_INTERVAL_MS 5000U
#define DTFS_BUDGET_SLEEP_MIN_MS 5U
#define DTFS_BUDGET_SLEEP_MAX_MS 25U
/* D3 pool-drain states (design 2026-11-18): HEALTHY = dirty below the low
 * watermark; THROTTLED = admission is pacing new buffered writes; STALLED =
 * the drain made no progress for drain_stall_ms while the dirty set sits at
 * the high/hard watermark (bounded fallback: admission fails fast instead of
 * sleeping out the pressure deadline). */
#define DTFS_DRAIN_HEALTHY 0
#define DTFS_DRAIN_THROTTLED 1
#define DTFS_DRAIN_STALLED 2
/* Read cohort workers (concurrent READ_BATCH frames) and background writeback
 * workers (frames in flight across inodes). */
#define DTFS_READ_WORKERS 8U      /* default cohort workers (16 concurrent faults) */
/* Rank 10 (A10): the old "8 native permits" cap was stale -- the kernel
 * server's dts_dispatch has no read admission, so reads are not limited to
 * 8 concurrent frames server-side; the knob may go past the old ceiling
 * (slots remain the real transport bound). */
#define DTFS_READ_WORKERS_MAX 16U /* ceiling for the read_workers param */
#define DTFS_DIRTY_WORKERS 16U
#define DTFS_WB_MAX_ACTIVE 32U
/* Metadata cache lifetime: the claim lease on exclusive mounts, else the
 * historical compat window. */
#define DTFS_CLAIM_META_TTL (30UL * HZ)
#define DTFS_COMPAT_META_TTL (2UL * HZ)
/* Bounded queue of CLOSE requests produced by inode eviction; eviction must
 * never issue network I/O itself. */
#define DTFS_CLOSE_QUEUE_MAX 4096U
/* Bounded queue of asynchronous DTFS_BARRIER_DISCARD requests (K-P0-2);
 * inode eviction must never block on TCP I/O. */
#define DTFS_DISCARD_QUEUE_MAX 4096U
/* Cap on queued (not yet running) background writeback frames per mount: the
 * workqueue's max_active bounds only execution, so without this a 1 s dirty
 * worker round on a large inode can convert the whole dirty set (hundreds of
 * MiB) into unreclaimable PG_writeback pages in one burst.  Beyond the cap the
 * flush path submits inline, which turns the queue into backpressure on the
 * dirty worker instead of unbounded memory. */
#define DTFS_WB_QUEUE_MAX 64U
/* Largest opcode we count individually in the debugfs stats file. */
#define DTFS_RPC_OP_MAX 64U
/* Content-addressed write cache: one copy per unique frame content, shared by
 * every inode/offset that wrote those exact bytes.  Per-inode offset slots
 * remember the last content successfully stored at an offset, so a
 * byte-identical rewrite (same inode, offset, content, epoch) can skip the
 * network write: the server already holds those bytes. */
#define DTFS_DEDUP_BUCKETS 256U
#define DTFS_DEDUP_SLOTS 256U
#define DTFS_BATCH_HEADER_BYTES 4U
#define DTFS_BATCH_ITEM_BYTES 28U
#define DTFS_BATCH_REPLY_BYTES 8U
/* Mount/module default for writeback_frame_bytes: the legacy 1 MiB frame.
 * 4 MiB frames cost slots x 4 MiB of transport buffers (32 x 4 MiB = 128 MiB
 * of a 512 MiB mount cache), so the larger geometry is opt-in where the
 * write-drain profile needs it. */
#define DTFS_WB_FRAME_BYTES_DEFAULT DTFS_MAX_PAYLOAD
/* statfs_usage= mount option values (prd/csi-per-pv-df.md): which inode's
 * USAGE(43) subtree answers statfs "used".  MOUNT_ROOT is the historical
 * K-14 behaviour (this mount's root_ino); PATH uses the queried dentry's own
 * directory inode so each csidata PV bind mount reports its own subtree. */
#define DTFS_STATFS_USAGE_MOUNT_ROOT 0U
#define DTFS_STATFS_USAGE_PATH 1U
enum dtfs_rpc_prio {
 DTFS_PRIO_URGENT = 0,
 DTFS_PRIO_CONTROL = 1,
 DTFS_PRIO_BULK = 2,
 DTFS_PRIO_COUNT = 3,
};
struct dtfs_slot_waiter {
 struct list_head node;
 struct completion done;
 u8 prio;
 bool granted;
};
struct dtfs_slot_pool;
struct dtfs_slot {
 struct dtfs_slot_pool *pool;
 struct mutex lock;
 struct socket *socket;
 void *buffer;
 unsigned long deadline;
 unsigned long held_since;
 unsigned long last_used;
 u64 cur_wait_ns;
 /* Reconnect backoff: consecutive failures double the delay (50 ms..2 s). */
 unsigned int failures;
 unsigned long retry_at;
 /* A11 repair-route: set by dtfs_exchange() when a VALID server reply
  * arrived (even if it carried an errno); dtfs_rpc reads it before
  * releasing the slot to distinguish a server-replied refusal from a
  * transport/deadline failure. */
 bool replied;
 bool bw_exempt;
 bool charged;
 bool cur_waited;
 u8 cur_prio;
};
/* Reusable DTF1 TCP slot pool (UC-036 adaptive 3-tier priority scaling).
 * Used for both the control/metadata channel (ctrl_pool -> dtfs-server) and,
 * when data_addr/data_port are mounted, the independent split data-plane
 * channel (data_slots -> dtfs-clientd). */
struct dtfs_slot_pool {
 struct sockaddr_in address;
 bool is_data;
 unsigned int slots_count;
 unsigned int min_slots;
 unsigned int active_slots;
 u32 buf_bytes;
 spinlock_t queue_lock;
 struct list_head waiters[DTFS_PRIO_COUNT];
 atomic_t cursor;
 unsigned int permits_inuse;
 unsigned int bulk_permits_inuse;
 unsigned int probe_prev_slots;
 unsigned int ctrl_streak;
 u64 completed_seq;
 u8 scale_state;
 unsigned int win_ops;
 unsigned int win_contended;
 u64 win_units;
 u64 win_total_ns;
 u64 win_rpc_ns;
 u64 win_start_ns;
 u64 base_rate;
 u64 base_total_ns;
 u64 base_rpc_ns;
 unsigned long scale_backoff_until;
 unsigned int scale_backoff_ms;
 struct dtfs_slot *slots;
};
struct dtfs_budget {
 atomic64_t used;
 /* Owned by the page reference even after sb teardown. Units are pages. */
 atomic64_t charged_pages;
 atomic64_t page_returns;
 u64 limit;
 refcount_t refs;
 atomic64_t inodes_live;
 atomic64_t dir_entries_live, dir_entry_bytes, dir_index_bytes;
 atomic64_t dir_alloc_failures, dir_reclaimed, dir_index_failures;
 atomic64_t dir_remote_switches, dir_remote_lookups, dir_remote_readdir;
 atomic64_t dirty_bytes;
 atomic64_t wb_inflight_bytes;
 atomic_t writer_leased;
 atomic_t unsafe;
 unsigned long last_write_jiffies;
};
/* Live inode count lives here, not in dtfs_sb: dtfs_free_inode runs as an RCU
 * callback (s_op->free_inode -> i_callback) that can execute after put_super
 * cleared s_fs_info, so it may only touch refcounted/static state.  The inode
 * holds a budget reference, so this struct outlives the callback. */
/* CLOSE requests queued by inode eviction; eviction never does network I/O. */
struct dtfs_close_req {
 struct list_head node;
 u64 ino, fh;
};
/* Async DTFS_BARRIER_DISCARD requests queued by eviction/unlink/rename. */
struct dtfs_discard_req {
 struct list_head node;
 u64 ino;
};

/* D5 (2026-11-18, 25.24 wire evidence): a queued CLOSE must never overtake a
 * frame still carrying the same fh on another connection.  Every tracked
 * frame bumps `inflight` at enqueue/send; a CLOSE that finds a live count is
 * parked here (one per fh) and delivered by the last frame's completion --
 * bounded by a deferral deadline (close-with-drain) and flushed at teardown. */
#define DTFS_FH_TRACK_BUCKETS 256U
struct dtfs_fh_track {
 struct hlist_node node;
 u64 fh;
 atomic_t inflight;
 bool close_pending;
 struct dtfs_close_req *deferred;
 unsigned long deadline;
};
struct dtfs_sb;
/* Sharded background writeback: several flush streams instead of one. */
struct dtfs_dirty_worker {
 struct delayed_work work;
 struct dtfs_sb *sbi;
};
/* Concurrent READ_BATCH cohorts. */
struct dtfs_lookup_worker {
 struct work_struct work;
 struct dtfs_sb *sbi;
};
struct dtfs_read_worker {
 struct work_struct work;
 struct dtfs_sb *sbi;
};
/* Page-fault read queued for READ_BATCH coalescing (opcode 31).  Heap
 * allocated and reference counted (waiter + queue/worker) so the waiter can
 * abandon it on a bounded timeout without any use-after-free: the worker
 * re-checks `abandoned` before touching the page and never completes an
 * abandoned request.  The waiter owns the page lock and a page reference;
 * the worker only copies bytes.  With `buffer` set the bytes land in a
 * kernel buffer instead of a page. */
/* ---- local-first metadata (2026-11-12) ---- */
/* Only the name, identity, type and journal dependency survive a lookup.
 * Mutable attributes come from a live inode or GETATTR. The client cookie
 * stays stable for the lifetime of this entry (seekdir semantics). */
struct dtfs_dir_ent {
 struct list_head node;
 struct hlist_node hnode;   /* B14: name-index chain (see dir_hash) */
 u64 ino;
 u64 cookie;
 u64 create_seq;   /* journal seq of the inode's CREATE (0 = server-known) */
 u32 len, kind;
 char name[];
};
/* One queued metadata-journal record; body layout mirrors dtf1_proto.h. */
struct dtfs_journal_rec {
 struct list_head node;
 u64 seq;
 /* H28: claim epoch at append time.  A record queued under an older epoch
  * names the previous server generation's ino/dir space (a restart wiped
  * it); the journal worker retires such records instead of applying them. */
 u64 epoch;
 u64 budget_charge;
 u32 type;
 u32 body_len;
 s32 drop_err;
 char body[];
};
struct dtfs_local_xattr {
 struct list_head node;
 u32 nlen;
 u32 vlen;
 bool removed;   /* tombstone: the name was removed locally */
 char data[];    /* name then value */
};
/* One name lookup parked in the LOOKUP_BATCH(40) cohort.  The caller owns
 * one reference and waits for completion; the worker holds the queue
 * reference while the request is in flight.  The caller applies the result
 * (iget + d_splice_alias) in its own context, so the worker never touches
 * dentries. */
struct dtfs_lookup_req {
 struct list_head node;
 struct dtfs_sb *sbi;
 u64 dir_ino;
 u32 len;
 u64 queued_ns;
 refcount_t refs;
 struct completion done;
 bool inflight;              /* this request owns the mount inflight ref */
 int result;                 /* 0 or -errno */
 struct dtfs_stat stat;
 char name[NAME_MAX + 1];
 struct dtfs_lookup_req_owner { struct dtfs_sb *sbi; } owner;
};
struct dtfs_read_req {
 struct list_head node;
 struct dtfs_sb *sbi;
 struct page *page;
 void *buffer;
 u64 ino, fh, offset;
 unsigned int size;
 unsigned int length;
 u64 queued_ns;      /* ktime at enqueue, for cohort queue-wait accounting */
 /* Claim epoch at enqueue: a handle-error retry after the server restarted
  * (ino numbers are reused) must not reopen an unrelated file by ino. */
 u64 epoch;
 /* Inode write generation at enqueue: an rcache block cached before any
  * later content change must not serve this fault. */
 u64 wgen;
 /* Caller deadline (jiffies, 0 = the fault path's default 2*DTFS_TIMEOUT
  * budget): the digest lazy hash passes digest_wait_ms here so one
  * cache-miss page cannot outlive the getxattr's promised bound. */
 unsigned long deadline;
 int result;
 bool abandoned;
 /* O_DIRECT-class read through this file description: the disk tier is not
  * consulted for it and its result is not written there (Phase 4 red line;
  * UC-031 A1 still swallows the flag for cache/page-cache semantics). */
 bool no_disk;
 refcount_t refs;
 struct completion done;
};
/* Node-level (module singleton) shared resource pool, A20.  Every mount
 * charges page cache, inode/ACL, transport and dedup/read-cache shares against
 * the pool; a mount's own cache_bytes still bounds that mount.  The pool cap
 * defaults to pool_percent of RAM (module parameter) and is fixed when the
 * first mount initialises it. */
#define DTFS_PROV_BUCKETS 1024U
#define DTFS_PROV_MAX 8192U
struct dtfs_dedup_prov {
 struct hlist_node node;
 struct hlist_node ino_node;
 struct list_head lru;
 u64 ino, offset;
 u64 claim_root, dedup_epoch;
 /* H4 (static audit 2026-11-18): the claim grant epoch this provenance was
  * recorded under.  Elision requires exact equality with the writing
  * mount's current claim epoch -- dedup_epoch is mount-local (always starts
  * at 1) and claim_root collides across servers, so together they could
  * make two different servers look like one and silently elide a WRITE. */
 u64 claim_epoch;
 u64 content_id;             /* unique identity of the retained byte copy */
 u32 len, hash;
};
struct dtfs_rcache_entry {
 struct hlist_node node;
 struct list_head lru;
 u64 ino, offset;
 u64 mount_id;
 u64 claim_root;
 /* H4: claim grant epoch the block was fetched under; served only to a
  * mount holding the same grant (server restart = new epoch = no serve). */
 u64 server_epoch;
 /* Inode write generation captured when the read was enqueued; a fault
  * enqueued after any content change rejects (and reclaims) this block. */
 u64 wgen;
 u32 len;
 u8 data[];
};

/* Phase 4 node-level local-disk read cache.  Entries share the rcache key
 * domain (ino, page-aligned offset, len) and are invalidated at the same
 * points; the on-disk copy is a per-entry file under one namespace directory
 * that exists only for this module load (never reused across boots). */
#define DTFS_DISK_NAME_MAX 96
#define DTFS_DISK_SWEEP_BATCH 32
#define DTFS_DISK_QUEUE_MAX 96
/* GAP-G7 read-path health gate: consecutive bounded-wait timeouts that trip
 * the bypass, and the probe interval while bypassed. */
#define DTFS_DISK_SLOW_LIMIT 3
#define DTFS_DISK_PROBE_MS 1000
#define DTFS_DISK_DEADLINE_MAX_MS 10000U
#define DTFS_DISK_HDR_MAGIC 0x314b4344U /* "DCK1" little-endian */
struct dtfs_disk_hdr {
 __le32 magic;
 __le32 len;
 __le64 ino;
 __le64 offset;
 __le32 crc;
 __le32 reserved;
};
/* In-memory index node (the namespace is never scanned, so an entry exists
 * only after a fill under this module load).  refs keeps a serve reading the
 * file alive while eviction/invalidation removes it from the index. */
struct dtfs_disk_entry {
 struct hlist_node node;
 struct hlist_node ino_node;
 struct list_head lru;
 u64 ino, offset;
 /* H4: claim grant epoch this block was fetched under (see rcache). */
 u64 server_epoch;
 u64 wgen; /* generation when the underlying read started, before async fill */
 u32 len;
 u32 meta_charge;
 atomic_t refs;
 bool dead;
 char name[DTFS_DISK_NAME_MAX];
};
struct dtfs_disk_store {
 struct mutex lock;              /* index/LRU/capacity; never across file IO */
 bool running;                   /* namespace bound for this module load */
 struct path root;               /* <base>/<namespace> directory */
 char root_path[DTFS_CDISK_PATH_MAX];
 char *base_path;                /* kstrdup of the bound node path */
 u64 bytes;                      /* bound configuration, frozen per bind */
 unsigned int percent;
 u64 min_free, block_bytes;
 u64 capacity, used;
 u64 meta_used, meta_cap;        /* entry metadata bytes charged to node pool */
 u64 pool_id;
 struct hlist_head buckets[DTFS_PROV_BUCKETS];
 struct hlist_head ino_buckets[DTFS_PROV_BUCKETS];
 struct list_head lru;
 atomic64_t seq;                 /* unique file names within this load */
 struct workqueue_struct *wq;    /* single-thread fills + file deletes */
 /* GAP-G7: hit reads run here (own workers), never on the caller's read
  * worker; the caller only waits a bounded deadline. */
 struct workqueue_struct *read_wq;
 atomic_t slow_streak;           /* consecutive bounded-wait timeouts */
 atomic_t gate_bypassed;         /* 0 healthy, 1 disk tier bypassed */
 unsigned long probe_after;      /* jiffies; next allowed probe read */
 atomic_t queued;
 atomic_t active;                /* mounts currently using the store */
 struct work_struct sweep_work;
 bool sweep_scheduled;
 atomic64_t entries;
 atomic64_t hits, misses, fills, evictions;
 atomic64_t bypassed_full, bypassed_error, corrupt, direct_bypassed;
 atomic64_t fill_errors, fill_dropped, orphaned;
 atomic64_t io_charge, io_peak, io_refused, stale_fills;
 atomic64_t read_timeouts, gate_bypass, gate_recovered;
};
/* G11 W2 isolated-writeback dirty staging (prd/local-disk-cache.md A04 /
 * prd/memory-first-writes.md).  Dirty frames the network lane cannot drain
 * (writeback queue / in-flight backlog beyond the immediate window) are
 * copied asynchronously to <cache_disk>/dirty/<mount>/ before their pages go
 * clean; the bytes stay readable from the staging area and the drain lane
 * reads them back and uploads them FIFO once the network is idle.  Staging
 * is volatile, never persistence: fsync/close barriers drain staged bytes
 * through the server exactly like dirty pages, and every remount discards
 * the staging namespace without replay. */
#define DTFS_STAGE_DIR_NAME "dirty"
#define DTFS_STAGE_NAME_MAX 64
#define DTFS_STAGE_HDR_MAGIC 0x32535444U /* "DTS2" little-endian */
#define DTFS_STAGE_MAX_JOBS 4U          /* queued/running persistence jobs */
#define DTFS_STAGE_GATE_COOLDOWN_MS 5000U
#define DTFS_STAGE_RETRY_MIN_MS 200U
#define DTFS_STAGE_RETRY_MAX_MS 2000U
#define DTFS_STAGE_DEFAULTS_MAX (1ULL << 30) /* auto capacity ceiling */
struct dtfs_stage_mem {
 refcount_t refs;
 u32 len;
 u8 data[];
};
/* One contiguous run of pages inside a staged batch; page offsets are
 * relative to the batch's first page, file_off is the payload slot offset. */
struct dtfs_stage_run {
 u32 start;
 u32 npages;
 u32 file_off;
 u32 bytes;                  /* valid bytes (last page may be partial) */
};
struct dtfs_stage_ent {
 struct list_head node;      /* mount FIFO while on_list */
 struct inode *inode;        /* held reference until the entry dies */
 u64 ino;
 u64 epoch;                  /* claim epoch captured at staging time */
 u64 offset;                 /* page-aligned offset of the first page */
 u32 npages;
 u32 len;                    /* payload bytes = npages << PAGE_SHIFT */
 u32 live_bytes;
 u32 nruns;
 bool on_list;
 bool inflight;              /* the drain lane owns this entry */
 bool publishing;            /* dtfs_stage_flush() is still populating/publishing */
 bool dead;
 bool zombied;
 bool disk_backed;           /* the payload file exists */
 refcount_t refs;            /* FIFO base ref + readers/jobs/owners */
 char name[DTFS_STAGE_NAME_MAX];
 struct dtfs_stage_mem *mem; /* payload until persisted (stage.lock) */
 unsigned long *live;        /* bitmap over npages (stage.lock) */
 struct dtfs_stage_run runs[];
};
struct dtfs_stage_job {
 struct work_struct work;
 struct dtfs_sb *sbi;
 struct dtfs_stage_ent *ent;
};
struct dtfs_stage {
 struct workqueue_struct *wq;      /* payload persistence, max_active 2 */
 spinlock_t lock;                  /* FIFO/index/capacity; never across IO */
 struct list_head fifo;            /* staging order (oldest first) */
 struct list_head zombies;         /* dead entries awaiting file cleanup */
 u64 capacity;                     /* hard byte bound (mount option) */
 u64 used;                         /* live staged bytes (gauge) */
 u64 mem_used;                     /* payload not yet persisted */
 atomic64_t seq;                   /* unique payload file names */
 atomic_t jobs;                    /* queued + running persistence jobs */
 atomic_t fifo_count;              /* entries on fifo (lock-free peek) */
 atomic_t barrier;                 /* a filesystem barrier is running */
 atomic_t inflight;                /* entries owned by the drain lane */
 unsigned long gate_until;         /* staging paused until this jiffy */
 /* G11 W4: while set, in-flight/queued background frames are demoted to the
  * staging lane (send stalled: TCP black-holed with no acks) instead of
  * waiting out one RPC deadline per frame. */
 unsigned long demote_until;
 unsigned long drain_retry_at;
 unsigned int drain_backoff_ms;
 struct delayed_work drain_work;
 bool drain_initialized;
 bool started;
 atomic_t drain_running;
 char dir_path[DTFS_CDISK_PATH_MAX];
 /* A04/QA-001 telemetry (names frozen with the gate driver aliases). */
 atomic64_t spill_bytes;           /* cumulative bytes absorbed */
 atomic64_t drain_read_bytes;      /* bytes read back from staging */
 atomic64_t drain_bytes;           /* staged bytes uploaded */
 atomic64_t failures;              /* absorb/drain/persist failures */
 atomic64_t persist_errors;
 atomic64_t batches;               /* staged batches */
 atomic64_t cancelled_bytes;       /* newest write superseded staged page */
 atomic64_t discarded_bytes;       /* dropped without upload (teardown) */
 atomic64_t epoch_drops;           /* dropped on claim-epoch move */
 atomic64_t read_bytes;            /* foreground bytes served locally */
 atomic64_t reads;                 /* foreground reads served locally */
 atomic64_t order_defers;          /* fresh frames deferred behind staging */
 atomic64_t cancel_waits;          /* barriers waiting on a cancelled upload */
 atomic64_t full_bypass;           /* staging skipped at the capacity bound */
 atomic64_t demote_events;         /* send-stall demotion windows armed */
 atomic64_t demote_bytes;          /* bytes staged because of a send stall */
 /* A4-C2 (A04 0527): a writeback send that cannot even be admitted (all RPC
  * slots pinned behind a frozen peer -> dtfs_slot_get() EAGAIN/ENOBUFS)
  * never enters the in-flight state, so the in-flight send-stall trigger
  * cannot see it.  The timestamp of the last such admission failure lets
  * the same trigger arm from that evidence instead. */
 unsigned long admit_stall_at;     /* jiffies of the last admission EAGAIN */
 atomic64_t demote_admit_events;   /* demotion windows armed by that path */
 /* G11 W5 (KASAN 2026-11-19): staging entries index their per-page bitmap
  * and payload by PAGE OFFSET from the first page, so only frames whose
  * writeback runs tile that offset space contiguously may be published.
  * Disjoint (gapped) frames take the network lane instead; count them here. */
 atomic64_t gapped_frames;
 /* G11 W5 (A04-C3 both-frozen): the persist lane's progress clock.  Set
  * when the first persist job of a burst is queued and refreshed by every
  * completion while jobs remain; a parked cache disk (dm-suspend) leaves it
  * stale and a foreground write refuses to wait on an unreservable page
  * budget forever (retryable -EBUSY well inside the 150 s gate window). */
 unsigned long persist_busy_since;
 bool persist_stall_latched;
 atomic64_t persist_stalls;        /* persist-stall episodes observed */
 /* xarray reservations left behind by pages skipped at flush time (they
  * carry no staged entry and must never block the inode's fresh frames). */
 atomic64_t reservation_leftovers;
};
struct dtfs_host_bw {
 atomic64_t rx_tat_ns;
 atomic64_t tx_tat_ns;
 atomic64_t lo_rx_tat_ns;
 atomic64_t lo_tx_tat_ns;
 atomic64_t disk_tat_ns;
 atomic64_t detected_mbps;
 atomic64_t sample_jiffies;
 atomic64_t rx_bytes;
 atomic64_t tx_bytes;
 atomic64_t disk_bytes;
 atomic64_t throttle_waits;
 atomic64_t throttle_ns;
};
struct dtfs_pool {
 struct mutex lock;                 /* membership/admission; never across RPC */
 u64 cap;
 atomic64_t used, peak;
 /* D3: node-wide dirty-page bytes (pages between dirty_folio and writeback
  * completion; invalidate of a still-dirty page subtracts too).  Drives the
  * write-path watermark throttle and is exported in every mount's stats. */
 atomic64_t dirty_bytes;
 /* D3 continued (pool-drain design 2026-11-18): node-wide drain signal.
  * wb_inflight_bytes counts pages handed to WRITE/WRITE_BATCH but not yet
  * finished (so D - I is the part of the dirty set not yet being drained);
  * wb_drained_bytes is the successful-completion counter the watchdog turns
  * into the drain-rate EWMA, and dirty_tat_ns is the GCRA clock for the
  * buffered-write ingress quota.  All lock-free: watchdog writes, admission
  * reads. */
 atomic64_t wb_inflight_bytes;
 /* G11 W4 send-stall demotion: jiffies at which the current continuous
  * writeback-in-flight period started (0 while nothing is in flight) and the
  * last jiffies at which a writeback frame was acknowledged.  Frames stuck
  * behind a black-holed TCP (no error, no ack) age both, letting the staging
  * lane demote instead of waiting out one RPC deadline per frame. */
 atomic64_t wb_inflight_epoch_jiffies;
 atomic64_t drain_last_ack_jiffies;
 atomic64_t wb_drained_bytes;
 atomic64_t dirty_tat_ns;
 atomic64_t drain_rate_bps;
 atomic64_t drain_sample_jiffies;  /* node-wide 500 ms sampling gate */
 atomic64_t drain_last_drained;    /* wb_drained_bytes at the last sample */
 atomic64_t drain_last_dirty;      /* dirty_bytes at the last sample */
 atomic64_t drain_last_progress;   /* jiffies of the last observed progress */
 atomic64_t drain_progress_streak; /* consecutive progress samples (capped) */
 atomic64_t drain_stall_events, drain_recover_events;
 atomic_t drain_state;             /* DTFS_DRAIN_{HEALTHY,THROTTLED,STALLED} */
 /* D3 bounded-fallback evidence counters (node-wide). */
 atomic64_t admit_fast_busy, direct_admit_busy, wb_defer_skips;
 atomic64_t meta_gate_timeout, reclaim_forced, dirty_account_clamp;
 atomic64_t dirty_ingress_waits, dirty_ingress_wait_ms;
 struct list_head mounts;
 unsigned int mount_count;
 /* Pressure progress waitqueue: every budget byte returned anywhere on the
  * node (page eviction, inode/link teardown, unmount) wakes the waiters. */
 wait_queue_head_t budget_wait;
 atomic64_t budget_wake_seq;
 /* Node-level content-addressed write cache (one local copy per content). */
 struct mutex dedup_lock;
 struct list_head dedup_buckets[DTFS_DEDUP_BUCKETS];
 struct list_head dedup_lru;
 u64 dedup_cap, dedup_used;
 u64 dedup_serial;
 unsigned int dedup_entries;
 struct hlist_head prov_buckets[DTFS_PROV_BUCKETS];
 struct hlist_head prov_ino_buckets[DTFS_PROV_BUCKETS];
 struct list_head prov_lru;
 unsigned int prov_count;
 /* Node-level read-block cache shared by claim mounts. */
 struct mutex rcache_lock;
 struct hlist_head rcache_buckets[DTFS_PROV_BUCKETS];
 struct list_head rcache_lru;
 u64 rcache_cap, rcache_used;
 /* Pool-level event counters (evidence for A20). */
 atomic64_t dedup_evictions, dedup_shared_hits, dedup_created;
 atomic64_t rcache_fills, rcache_evictions;
 atomic64_t prov_scan_entries, rcache_scan_entries;
 atomic_t active_writers;
 struct dtfs_host_bw host_bw;
 /* Phase 4 node-level local-disk read cache (one store per node). */
 struct dtfs_disk_store disk;
};
/* Per-CPU hot-path counters.  A shared atomic64 incremented by every
 * buffered write() bounces one cacheline across all writer CPUs; the same
 * counters kept per CPU cost one uncontended increment.  The stats file
 * sums them, so the numbers stay exact. */
struct dtfs_hotstats {
 u64 write_enter, write_begin, caps_cached;
};
/* Separate generations let a live policy update disable one quota without
 * traversing or resetting the other ledger in the admission path. */
struct dtfs_quota_index {
 struct rb_root root;
 u64 epoch;
 u64 server_limit;
 u64 mount_limit;
 bool configured;
 unsigned long cursor;
 unsigned long end;
 atomic64_t used;
 atomic64_t probed;
 atomic64_t recovered;
};

struct dtfs_sb {
 struct sockaddr_in address;
 char *token;
 size_t token_len;
 u64 root_ino, cache_bytes, page_cache_bytes, sock_buf_bytes;
 /* D9/L3：挂载 owner 身份（mount(2) 调用者的 active pidns inum 与 tgid），
  * 在 dtfs_fill_super 里捕获一次，随后每条连接的 AUTH 都重发这一份。重连
  * 常发生在 kworker（写回/心跳）上下文，若每次取 current 会把服务端记录的
  * owner 覆写成 init pidns + 内核 pid。 */
 u64 owner_pidns;
 u32 owner_pid;
 /* QA-001 B13-C3: mounting uid (init_user_ns), captured once in fill_super
  * with the owner identity above and replayed in every AUTH header's `size`
  * slot; the server stores it as the connection identity its mount-prefetch
  * directory authorization keys on (0 = root, the pre-slot default). */
 u32 owner_uid;
 struct dtfs_budget *budget;
 atomic64_t request_id;
 struct super_block *sb;
 struct delayed_work lease_work;
 bool lease_work_initialized;
 /* High-watermark page-pool maintenance (see dtfs_pool_watch_work). */
 struct delayed_work pool_watch_work;
 bool pool_watch_initialized;
 struct dtfs_dirty_worker dirty_workers[DTFS_DIRTY_WORKERS];
 bool dirty_workers_initialized;
 bool dirty_dispatch_stop;
 /* Final teardown spliced the dirty list; track must refuse new links. */
 bool dirty_closed;
 atomic_t dirty_cursor;
 struct workqueue_struct *wb_wq;
 atomic_t wb_queued;
 struct work_struct close_work;
 /* D5: per-fh in-flight tracking (close deferral). */
 spinlock_t fh_track_lock;
 struct hlist_head fh_tracks[DTFS_FH_TRACK_BUCKETS];
 struct delayed_work close_timeout_work;
 bool close_work_initialized;
 spinlock_t close_lock;
 struct list_head close_queue;
 atomic_t close_queued;
 /* K-P0-2: async BARRIER_DISCARD queue drained on system_unbound_wq. */
 struct work_struct discard_work;
 bool discard_work_initialized;
 spinlock_t discard_lock;
 struct list_head discard_queue;
 atomic_t discard_queued;
 struct dtfs_read_worker read_workers[DTFS_READ_WORKERS_MAX];
 bool read_workers_initialized;
 spinlock_t read_lock;
 struct list_head read_queue;
 atomic_t read_cursor;
 /* LOOKUP_BATCH(40) cohort (see dtfs_lookup_work). */
 spinlock_t lookup_lock;
 struct list_head lookup_queue;
 struct dtfs_lookup_worker lookup_worker;
 bool lookup_initialized;
 atomic_t lookup_inflight;  /* queued + in-worker lookups across the mount */
 atomic_t read_inflight;    /* queued + in-worker cohort reads */
 /* Signalled when read_inflight drops; kill_sb waits here (bounded) before
  * kill_anon_super so no request holds a page reference across eviction. */
 wait_queue_head_t read_progress;
 /* local-first metadata: ino lease + journal */
 struct mutex ino_lease_lock;
 atomic64_t ino_next, ino_end;
 /* 0.1.5 stability: monotonic high-water ino + claim epoch of active lease so
  * an unclean server restart whose checkpoint rewound tree.next_ino never
  * re-issues inode numbers still resident in this client's icache. */
 atomic64_t ino_high_water;
 u64 ino_lease_epoch;
 spinlock_t journal_lock;
 struct list_head journal_queue;
 unsigned int journal_queued;
 atomic64_t journal_enq, journal_applied, journal_bytes;
 atomic64_t journal_urgent_seq;
 wait_queue_head_t journal_progress;
 wait_queue_head_t journal_space;
 struct workqueue_struct *journal_wq;
 struct delayed_work journal_work;
 bool journal_initialized;
 atomic_t journal_conn_fails;
 int journal_last_err;
 /* 0.1.5: pin in-flight journal v2 batch width across retries so a lost reply
  * never grows past journal_next_seq, and track latest J_SETATTR seq for cold
  * lookup consistency. */
 u64 journal_inflight_seq;
 unsigned int journal_inflight_count;
 atomic64_t journal_setattr_seq;
 /* 0.1.5: per-mount drain state so one stalled/EMFILE sibling mount never
  * poisons unrelated healthy mounts on the same host. */
 atomic64_t drain_sample_jiffies;
 atomic64_t drain_last_drained;
 atomic64_t drain_last_dirty;
 atomic64_t drain_last_progress;
 atomic64_t drain_progress_streak;
 atomic64_t drain_rate_bps;
 atomic64_t drain_stall_events, drain_recover_events;
 atomic_t drain_state;
 atomic64_t dir_cookie;
/* Speed-mode local setattr apply changes in memory only; every change is also
 * queued here and written through to the server in order.  Without the
 * write-through, an inode eviction (or the next mount) reads back the
 * pre-chmod attributes: observed in the field as docker image-layer /tmp
 * reverting 1777 -> 0755 after extraction, which made apt fail as _apt. */
 spinlock_t attr_sync_lock;
 struct list_head attr_sync_queue;
 /* Delayed so a burst of setattrs (dpkg/tar chmod storms) accumulates into
  * full META_BATCH frames instead of one-item round trips. */
 struct delayed_work attr_sync_work;
 /* Single sender for the queue: held by the worker for a whole run and by
  * flush (bounded inline drain), so sends follow queue order across both. */
 struct mutex attr_sync_send_lock;
 bool attr_sync_initialized;
 /* Teardown latch: set before the umount flush so nothing requeues or
  * re-arms the (already canceled) delayed work after sbi is freed. */
 bool attr_sync_stop;
 atomic_t attr_sync_queued;
 /* READDIR-based directory prefetch queue (see dtfs_rdp_fill).  Items hold a
  * reference on the parent dentry until the work item instantiates the
  * directory's children. */
 spinlock_t rdp_lock;
 struct list_head rdp_queue;
 struct work_struct rdp_work;
 bool rdp_initialized;
 /* Teardown latch: set in kill_sb before the work is canceled so in-flight
  * fills stop instantiating dentries/inodes on a dying superblock. */
 bool rdp_stop;
 /* Mount prefetch (PF-4 stage 2, prd/mount-prefetch.md §7): one worker walks
  * the server snapshot (DTFS_MOUNT_PREFETCH, op 44) in bounded chunks and
  * instantiates dentries/inodes; hot-file records warm page cache through
  * the ordinary readahead path after a (ino,size,mtime) version check.
  * Advisory: any error, budget cut or missing server capability degrades to
  * "skip".  prefetch_wait bounds mount(2)'s wait for the metadata phase. */
 struct work_struct prefetch_work;
 bool prefetch_initialized;
 bool prefetch_stop;
 bool prefetch_enabled;
 bool prefetch_meta_done;
 /* QA-001 B13-C5: the task currently inside the prefetch worker's
  * page_cache_sync_readahead() warming window.  dtfs_readahead() flags the
  * READ frames it issues for that task DTFS_READ_FLAG_NOHEAT so prefetch
  * pulls never bump the server's hot sketch; other tasks' reads stay
  * counted.  Cleared before the worker returns (only the address is ever
  * compared, never dereferenced by another task). */
 struct task_struct *prefetch_warm_task;
 wait_queue_head_t prefetch_wait;
 u32 prefetch_wait_ms;
 u32 prefetch_frame_bytes;
 u32 prefetch_min_recent_reads;
 u64 prefetch_max_dirs, prefetch_max_entries, prefetch_max_meta_bytes;
 u64 prefetch_max_files, prefetch_max_file_bytes, prefetch_max_blob_bytes;
 /* Set in dtfs_kill_sb: a cache-first mount must still flush on umount
  * (sync_filesystem inside generic_shutdown_super checks this latch). */
 bool flush_on_sync;
 bool claim_exclusive, claim_done, claim_unsupported;
 /* G11 W1: local_meta=on enables the local metadata journal on a shared
  * (non-exclusive) mount.  Requires the server to grant LOCAL_META and
  * JOURNAL_V2; the mount keeps its shared claim as the epoch source.
  * Default off — without the flag an exclusive mount behaves exactly as
  * before and a shared mount stays on one synchronous RPC per metadata op. */
 bool local_meta_opt;
 /* Mount declared fsync=memory: the server's WRITE acknowledgements already
  * make data visible, so fsync skips the FSYNC barrier RPC.  Default is the
  * durable contract (FSYNC RPC after the writeback drain). */
 bool fsync_memory;
/* meta_batch=off forces per-op CLOSE delivery even when the server grants
 * DTFS_CAP_META_BATCH: regression switch for the close/borrowed-handle race. */
 bool meta_batch_off;
 /* Phase 4 node-level local-disk read cache: this mount's resolved
  * configuration (module defaults overlaid with cache_disk_* mount options).
  * cache_disk_path owns the mount override; without one the path points at
  * the module parameter string.  The node store itself is shared (K2). */
 struct dtfs_cdisk_config cache_disk;
 char *cache_disk_path;
 /* This mount holds one reference on the node disk store. */
 bool cache_disk_joined;
 /* G11 W2: resolved dirty-staging capacity (0 = disabled, U64_MAX while the
  * parse stage still defers to the automatic size). */
 u64 cache_disk_dirty_bytes;
 struct dtfs_stage stage;
 /* Server granted DTFS_CAP_META_BATCH(35): metadata/close frames may be
  * coalesced.  Without it every op stays on its single-op path. */
 bool meta_batch_ok;
 u64 claim_epoch;
 unsigned long claim_epoch_jiffies;
 u32 claim_lease_secs, claim_granted;
 bool caps_done;
 u32 caps_granted, caps_data_proto;
 unsigned long meta_ttl;
 u64 mount_id;
 /* Optional, mount-local ext4 snapshots; never used by ordinary mounts. */
 struct file *gds_dir;
 struct xarray gds_files;
 struct mutex gds_lock;
 u64 gds_bytes, gds_output_ino;
 u32 gds_count;
 /* Optional backing-filesystem type reported by statfs (0 = DTFS_MAGIC,
  * set by explicit report_fstype= or gds_ext4_fd=) plus its stable
  * f_fsid.  Ordinary mounts never change statfs semantics. */
 u32 report_fstype;
 u64 report_fsid;
 /* statfs_usage=mount_root|path (default mount_root, prd/csi-per-pv-df.md):
  * MOUNT_ROOT keeps the historical K-14 answer (USAGE of this mount's
  * root_ino).  PATH answers statfs from the queried directory's own subtree,
  * so a csidata PV bind mount of /.csidata/<id8> reports that PV's usage
  * instead of the whole store.  Non-directory dentries and USAGE failures
  * fall back to the mount root (and then to the STATFS reply's store-wide
  * free counters, the pre-feature behaviour). */
 u8 statfs_usage;
 unsigned int slots_count;
 unsigned int min_slots;
 /* W2 write-frame geometry: the mount's configured writeback frame ceiling
  * in bytes (mount option / module default writeback_frame_bytes, clamped
  * to [DTFS_MAX_PAYLOAD, DTFS_WRITE_FRAME_MAX]).  This is also the slot
  * buffer size and the transport memory charge.  What may actually go on
  * the wire is min(this, DTFS_MAX_PAYLOAD) unless the server (or data
  * channel in v0.2 split mode) granted DTFS_CAP_WRITE_FRAME_4M (see
  * dtfs_wb_frame_max()). */
 u32 wb_frame_bytes;
 /* UC-036: 3-tier priority slot queue + closed-loop single-connection-first
  * adaptive scaling.  ctrl_pool carries metadata/control RPCs to address;
  * when data_addr/data_port are configured (v0.2 split data-plane channel),
  * data_slots carries READ/READ_BATCH/WRITE/WRITE_BATCH/DATA_BARRIER to
  * data_address (dtfs-clientd) independently of ctrl_pool. */
 struct dtfs_slot_pool ctrl_pool;
 struct sockaddr_in data_address;
 bool has_data_channel;
 bool data_caps_done;
 u32 data_caps;
 struct dtfs_slot_pool *data_slots;
 atomic64_t ev_slot_scale_ups, ev_slot_scale_rollbacks, ev_slot_scale_downs;
 atomic64_t ev_ctrl_preemptions;
 atomic64_t ev_ctrl_slot_reserves;
 struct mutex read_rate_lock, write_rate_lock, reclaim_lock;
 /* A20 node pool membership and this mount's shares of it. */
 struct dtfs_pool *pool;
 struct list_head pool_node;
 u64 dedup_budget, rcache_budget;
 /* A10 Rank 12 fill gating: stop filling when a whole fill window went
  * hitless (a cold >=10x working set makes every fill pure overhead). */
 atomic_t rcache_fill_window, rcache_hit_window;
 unsigned long rcache_fill_resume;
 /* 2026-11-19 mark-delete: the server grants DTFS_CAP_JOURNAL_BIG ->
  * journal frames may carry up to DTFS_JOURNAL_BIG_ITEMS records.
  * unlink_pending_since stamps the first deferred unlink so
  * unlink_defer_max_ms can bound the deferral with a journal sync. */
 bool journal_big_ok;
 unsigned long unlink_pending_since;
 u64 pool_reserve_total;
 bool pool_joined;   /* pool shares/caps charged by this mount */
 /* Bumped whenever the server's view of this mount may have changed (claim
  * epoch move, ESTALE refresh); elision provenances recorded under another
  * epoch never elide. */
 atomic64_t dedup_epoch;
 unsigned int reclaim_skip;
 /* Rotating reclaim window so admission cost stays bounded on many large
  * files instead of walking every mapping completely. */
 atomic_t reclaim_window;
 /* Only the per-mount pool watcher advances mapped_cursor. */
 unsigned long mapped_cursor;
 atomic_t read_budget_waiters;
 atomic_t write_budget_waiters;
 /* B14: rate limit for client-side VFS cache eviction under metadata
  * budget pressure (dtfs_meta_evict). */
 unsigned long meta_evict_at;
 /* Review F4: last dcache sweep (rate-limited against the dentry grace). */
 unsigned long meta_dcache_at;
 /* GCRA theoretical arrival times, one per direction and mount.  The extra
  * writeback-lane clock (wb_tat_ns) only exists when write_bps is finite:
  * writeback then gets wb_rate_share_pct of the configured rate and the
  * foreground writers the rest (D3 drain priority). */
 u64 read_bps, write_bps, read_tat_ns, write_tat_ns, wb_tat_ns;
 unsigned int dirty_age_ms;
 /* D4: bounded umount/shutdown dirty-drain, resolved at mount time
  * (mount option umount_drain_ms, else the module param, clamp 1..600 s). */
 unsigned int umount_drain_ms;
 /* D4: jiffies deadline of the in-progress umount dirty drain (0 = none).
  * Set by the kill_sb barrier and the flush_on_sync sync path; frames
  * submitted past it fail fast instead of burning an RPC deadline each. */
 unsigned long drain_deadline;
 unsigned long dirty_age, dirty_hard_line;
 /* A06-C2 product counter: cached oldest di->dirty_since over the dirty-listed
  * inodes, guarded by dirty_lock.  0 means "not established or invalidated":
  * every link only tightens an existing value, and the entry that carried the
  * value invalidates it when it is popped, so the stats reader re-derives a
  * bounded-prefix minimum instead of walking a large dirty set per read. */
 unsigned long dirty_oldest_since;
 spinlock_t dirty_lock;
 struct list_head dirty_inodes;
 /* Number of entries on dirty_inodes, guarded by dirty_lock.  The list owns
  * exactly one inode reference per entry; the counter lets flushers bound a
  * drain pass without counting list nodes by walking them. */
 unsigned int dirty_count;
 bool stopping;
 bool read_stopping; /* kill_sb read-cohort teardown before kill_anon_super */
 bool umounting;   /* kill_sb entered: cap RPC deadlines so worker runs end */
 /* Per-mount tracking for pending/running eager digest_work items so unmount
  * cancels delayed timers and waits for in-flight workers before eviction. */
 spinlock_t digest_list_lock;
 struct list_head digest_inodes;
 wait_queue_head_t digest_done;
 atomic_t digest_active;
 bool digest_closed;
 /* Debugfs instrumentation: per-mount counters so a slow write(2) can be
  * attributed to the exact kernel path without rebuilding.  rpc_ops[] counts
  * every transport exchange by opcode; the ev_* counters mark the entry
  * points a write syscall may traverse. */
 atomic64_t rpc_ops[DTFS_RPC_OP_MAX];
 /* Wire-byte census (A11 NETWORK_RE): every byte handed to or taken from the
  * transport on this mount, split tx/rx, header bytes included.  Same
  * per-mount lifetime as rpc_ops[]. */
 atomic64_t rpc_tx_bytes, rpc_rx_bytes;
 atomic64_t ev_read_buffer;
 struct dtfs_hotstats __percpu *hot;
 atomic64_t ev_cohort_batches, ev_wb_frames, ev_wb_open;
 atomic64_t ev_wb_errors, ev_reclaim_freed, ev_wb_gone;
 atomic64_t ev_page_local_denied, ev_page_pool_denied;
 atomic64_t ev_reclaim_fg_windows, ev_reclaim_fg_progress;
 atomic64_t ev_mapped_scanned, ev_mapped_attempts, ev_mapped_unmapped, ev_mapped_invalidated;
 atomic64_t ev_mapped_multi_seen, ev_mapped_multi_attempts, ev_mapped_multi_invalidated;
 atomic64_t ev_mapped_writer_invalidated;
 atomic64_t ev_mapped_missing, ev_mapped_lock_skipped, ev_mapped_zero_maps, ev_mapped_over_limit;
 atomic64_t ev_mapped_excluded, ev_ra_pressure_declined;
 atomic64_t ev_meta_evictions;
 /* Feature 1 (Bazel digest xattr) counters (lazy PRD revision). */
 atomic64_t ev_digest_gets, ev_digest_lazy_sets, ev_digest_eager_sets;
 atomic64_t ev_digest_drops, ev_digest_oversize, ev_digest_evict;
 /* Shared-claim server-view reads (D01 window 8): every digest getxattr on
  * a shared mount re-reads the server's copy; exclusive claims count 0. */
 atomic64_t ev_digest_srv_reads;
 /* D01-C5 content-version handshake: preconditioned digest SETXATTRs the
  * server accepted / rejected with EAGAIN because a content change landed
  * between the hash and the set. */
 atomic64_t ev_digest_ver_sets, ev_digest_ver_rejects;
 /* D3: dirty-watermark throttle observability.  ev_dirty_throttle counts
  * write(2) entries held back at the high watermark; ev_dirty_throttle_ms
  * accumulates user-visible throttle latency; drained/redirty bytes are the
  * writeback outcome split (drain rate = d(wb_drained_bytes)/dt). */
 atomic64_t ev_dirty_throttle, ev_dirty_throttle_ms;
 /* G11 W4: cache-first (A02 fsync=memory) buffered writes that were admitted
  * up to the cache high watermark without the drain-rate ingress quota (the
  * quota is a durable-lane smoothing valve; the cache-first contract bounds
  * local-return writes by the cache budget alone). */
 atomic64_t ev_dirty_quota_bypass;
 /* G11 W5 (A04-C3 both-frozen): buffered writes that gave up with a
  * retryable -EBUSY because the page budget was unreservable while the
  * staging persist lane was parked (the bounded-failure evidence the gate
  * counts). */
 atomic64_t ev_write_stall_busy;
 /* G11 W6 (B01 real-node throughput split): where a buffered write's time
  * goes.  ev_write_admit_ns/ev_write_budget_ns accumulate the two sleeping
  * spots of write_begin; ev_write_begin counts pages, ev_write_slow the
  * pages whose whole write_begin took > 1 ms; ev_slot_wait_ns accumulates
  * the wait for an RPC slot.  Read with the op counters and the WB RPC
  * latency below to split client CPU / slot wait / RPC round trip. */
 atomic64_t ev_write_begin, ev_write_slow;
 atomic64_t ev_getattr_local_ns, ev_getattr_rpc_ns;
 atomic64_t ev_write_admit_ns, ev_write_budget_ns;
 atomic64_t ev_slot_wait_ns, ev_slot_wait_ns_max;
 /* Writeback frame RPC round trips (submit_pages end to end): count, total
  * nanoseconds, max.  The lane's achievable rate is 1 MiB frames x
  * concurrency / RTT; these numbers plus the occupancy high-water marks
  * separate "client serialized the frames" from "the peer answered slowly". */
 atomic64_t ev_wb_rpc_count, ev_wb_rpc_ns, ev_wb_rpc_ns_max;
 atomic64_t ev_wb_send_ns, ev_wb_reply_ns, ev_wb_dedup_ns, ev_wb_short_send;
 atomic64_t ev_fsync_drain_ns, ev_fsync_ack_ns, ev_fsync_acks;
 atomic64_t ev_wb_active_max, ev_wb_queued_max;
 /* W2 write-frame geometry (2026-11-20): largest writeback frame payload
  * actually acknowledged (bytes; 0 = none yet), how many acknowledged
  * frames exceeded the legacy DTFS_MAX_PAYLOAD, and frames re-collected
  * because the server grant no longer covered their size (a reconnect to a
  * server without DTFS_CAP_WRITE_FRAME_4M; the pages stayed dirty). */
 atomic64_t ev_wb_frame_max_bytes, ev_wb_frame_big, ev_wb_frame_shrink;
 atomic_t wb_active;
 atomic_t wb_jobs;
 /* G11 W7 (thaw recovery): RPC slot hold diagnostics.  A permit that is
  * never returned pins the whole lane (every request waits out its
  * deadline in dtfs_slot_get); ev_slot_hold_ns_max exposes a holder that
  * outlived its request deadline far enough to be a leak, and
  * slot_inuse (stats) shows how many permits are currently out. */
 atomic64_t ev_slot_hold_ns_max;
 /* B12/W4 (2026-11-19): the peer (or an intermediate LB/NAT) may close an
  * idle connection at any time; a dead but established TCP socket surfaces
  * as ECONNRESET/EPIPE/ETIMEDOUT on the next exchange.  ev_transport_errors
  * counts those failures, ev_reconnect_retries the transparent
  * reconnect-and-resend recoveries in the read path and retry-safe RPCs. */
 atomic64_t ev_transport_errors, ev_reconnect_retries;
 /* A11 repair-route: bounded resends after a server-replied EBUSY/ETIMEDOUT
  * refused a namespace mutation on a journal-less exclusive mount. */
 atomic64_t ev_server_refusal_resends;
 atomic64_t ev_wb_drained_bytes, ev_wb_redirty_bytes;
 atomic64_t ev_wb_dropped_unlinked;
 atomic64_t ev_meta_batches, ev_meta_items;
 atomic64_t ev_rcache_hits, ev_rcache_shared, ev_rcache_fill;
 atomic64_t ev_charge_forced;
 /* Metadata (inode) admission gave up fast instead of force-charging or
  * waiting out a starvation (D2): the charge had no pool headroom and the
  * bounded wait expired.  alloc_inode returns NULL on it, so a large
  * traversal fails within meta_admit_ms instead of nibbling inodes for
  * minutes. */
 atomic64_t ev_meta_admit_bounded;
/* Server-side inode pins (see dtfs_inode.pin_fh). */
 atomic64_t ev_pin_opened, ev_pin_failed, ev_pin_parked;
/* Pin coverage diagnostics (Docker close-ENOENT investigation): whether the
 * inode failing OPEN(ino) ever had a pin, whether pins die at eviction, and
 * whether a rename-over target had no client dentry to pin. */
 atomic64_t ev_open_enoent, ev_open_pinned, ev_pin_evicted, ev_open_pooled;
 atomic64_t ev_rename_target_absent;
/* close(2) swallowed a writeback error on an existing file: counted, and the
 * mapping error stays recorded for the next fsync/write. */
 atomic64_t ev_close_wb_err;
/* A23 fast paths: overlayfs trusted.overlay.* negative probes answered from
 * the per-inode bitmap, and successful FICLONE reflinks. */
 atomic64_t ev_ovl_xattr_cached;
 atomic64_t ev_clone;
/* Handle-refresh evidence for the close/in-flight-frame race (op35 P0). */
 atomic64_t ev_wb_stale_retries, ev_wb_open_err, ev_wb_enoent;
/* G14 handle-family accounting: OPEN refused with EMFILE by the server's
 * handle index (capacity, never a data error), writeback submissions deferred
 * by the sb-wide EMFILE backoff, and CLOSE delivery outcomes.  A handle the
 * client opened but never closed pins server-side state; close_sync /
 * close_dropped make that visible instead of silent. */
 atomic64_t ev_open_emfile, ev_emfile_backoff;
 atomic64_t ev_close_sync, ev_close_dropped, ev_close_err;
 atomic64_t ev_discard_queued, ev_discard_sent, ev_discard_dropped;
 unsigned long wb_emfile_until;   /* jiffies; writeback OPEN backoff gate */
/* Read-path attribution: where a 4 KiB random read spends its time.  The
 * probe/stats split it into cohort queue wait (enqueue -> dispatch), dispatch
 * (slot acquire + RPC) and the RPC itself; getattr counters prove the claim
 * mount serves stat locally. */
 atomic64_t ev_read_queue_ns, ev_read_queue_ns_max, ev_read_requests;
 /* B10 w16 (read-path liveness): read_ok_at is the jiffies of the last
  * successful READ reply; read_dead_until latches a read plane that has gone
  * dead past its transport budget -- a READ exchange burned DTFS_TIMEOUT
  * with no successful reply in that window.  While latched, cold reads fail
  * fast with -EIO instead of paying another transport budget per page (the
  * 20+ minute D-state window); any successful READ reply clears it, and
  * budget/staging pressure (which never touches the wire) never arms it. */
 unsigned long read_ok_at, read_dead_until, read_dead_probe_at;
 atomic64_t ev_read_plane_dead, ev_read_plane_dead_fails;
 atomic64_t ev_lookup_batches, ev_lookup_requests, ev_lookup_queue_ns;
 atomic64_t ev_snapshots, ev_local_lookup_hits, ev_local_creates;
 /* M13: SNAP_CLONE timeout recovery (retry + EEXIST stat lookup). */
 atomic64_t ev_snap_clone_retry, ev_snap_clone_recover;
 /* H3: local-lookup refresh GETATTR failures surfaced instead of instantiating
  * from the creation-time snapshot (D3/audit). */
 atomic64_t ev_lookup_refresh_err;
 /* H4 (static audit 2026-11-18): claim-grant epoch identity for the
  * node-level caches.  Every epoch move (server restart / re-grant) purges
  * this grant's rcache/disk entries and drops the mount's page cache so a
  * reused ino can never serve the previous generation's bytes. */
 atomic64_t ev_epoch_moves, ev_epoch_page_inval, ev_cache_epoch_purged;
 /* H19: epoch page sweep exited on its time budget instead of clearing. */
 atomic64_t ev_epoch_inval_budget;
 /* M6: epoch sweep deferred inodes still under writeback (never waited on
  * from the claim path). */
 atomic64_t ev_epoch_inval_deferred;
 /* P0 (2026-11-18 wedge): epoch moves serialise here and the purge +
  * page-cache sweep runs on epoch_sweep_work -- truncate_inode_pages must
  * never run inside an RPC/connect context (journal worker -> begin ->
  * claim), where it deadlocked past the soft-lockup watchdog. */
 struct mutex epoch_lock;
 struct delayed_work epoch_sweep_work;
 u64 epoch_sweep_old;
 unsigned long epoch_sweep_deadline;
 atomic64_t ev_epoch_sweeps, ev_epoch_sweep_collapsed;
 atomic64_t ev_epoch_sweep_retries, ev_epoch_sweep_giveup;
 /* H18: writeback/mmap opens refused because the inode predates a claim
  * epoch move (its ino may name a different file now). */
 atomic64_t ev_wb_epoch_stale;
 /* Elisions refused because the provenance was recorded under another
  * claim grant (cross-server / pre-restart). */
 atomic64_t ev_dedup_ident_mismatch;
 /* D5: CLOSE deferral behind in-flight frames (see struct dtfs_fh_track). */
 atomic64_t ev_close_deferred, ev_close_deferred_forced;
 atomic64_t ev_journal_frames, ev_journal_items, ev_journal_waits, ev_journal_gate;
 atomic64_t ev_meta_gate_fastfail;
 atomic64_t ev_ino_leases, ev_ino_collisions, ev_journal_drop, ev_journal_epoch_drop;
 /* G11/H28: frames retired by the server's frame-generation fence (frame
  * -ESTALE: the claim epoch moved between batch build and send) and records
  * rejected with a per-record conflict (-ESTALE: name reuse / replaced ino /
  * failed generation guard).  Both are zero on a single-writer mount. */
 atomic64_t ev_journal_fenced, ev_journal_conflict;
 atomic64_t ev_read_dispatch_ns, ev_read_dispatch_ns_max, ev_read_batches;
 atomic64_t ev_read_rpc_ns, ev_read_rpc_ns_max, ev_read_rpc_cnt;
 atomic64_t ev_readbatch_rpc_ns, ev_readbatch_rpc_ns_max, ev_readbatch_rpc_cnt;
 atomic64_t ev_ra_windows, ev_ra_declined;
 /* A10 Rank 2 proof counter: READAHEAD READ frames actually put on the
  * wire (one per window, repair resends included). */
 atomic64_t ev_ra_read_frames;
 /* A10 Rank 10 proof: concurrent READ frames put on the wire by the read
  * cohort (current and high-water mark). */
 atomic_t read_frames_inflight;
 atomic_t read_frames_inflight_max;
 /* A10 Rank 2 proof counters: readahead windows that failed a page-budget
  * reserve, the bounded reclaim retries made, and the retries that kept
  * the window. */
 atomic64_t ev_ra_reserve_fail;
 atomic64_t ev_ra_charge_batches, ev_ra_charged_pages;
 atomic64_t ev_ra_retry_ok;
 atomic64_t ev_getattr_local, ev_getattr_rpc, ev_setattr_local;
 atomic64_t ev_setattr_rpc;
 atomic64_t ev_attr_sync, ev_attr_sync_err;
 /* Directory prefetch: requests sent, dentries instantiated, entries skipped
  * (already cached, budget-denied or allocation failures). */
 atomic64_t ev_rdp_requests, ev_rdp_inodes, ev_rdp_skipped;
 /* Mount prefetch (op 44): rounds, applied dirs/entries, warmed pages,
  * ineligible hot files, malformed frames (contiguous prefix only) and
  * walks that degraded (capability absent, transport error, cancellation).
  * ev_prefetch_aborted counts walks cut short by the teardown latch or the
  * total prefetch_budget_ms deadline, so a paused/dead data plane is
  * attributable without reading dmesg. */
 atomic64_t ev_prefetch_rpc, ev_prefetch_dirs, ev_prefetch_entries;
 atomic64_t ev_prefetch_pages, ev_prefetch_skipped;
 atomic64_t ev_prefetch_short, ev_prefetch_degraded;
 atomic64_t ev_prefetch_aborted;
 /* Read requests whose data handle died between enqueue and dispatch
  * (close/evict raced the cohort) and were retried through a fresh
  * inode-addressed handle, plus the ones that could not be. */
 atomic64_t ev_read_handle_retries, ev_read_handle_retry_err;
/* Memory-cap and content-dedup accounting. */
 atomic64_t ev_mem_peak;
 atomic64_t ev_budget_resets, ev_read_abandoned;
/* Exchange-wait attribution (A23 RTT study): whether the reply header and
 * payload were already queued when the client looked (ready = no sleep) or
 * the client had to block.  A per-op header wait that is always needed is
 * the RPC's inherent scheduler round trip, not a redundant wakeup. */
 atomic64_t ev_recv_ready, ev_recv_wait, ev_payload_ready, ev_payload_wait;
 atomic64_t ev_dedup_checks, ev_dedup_elided, ev_dedup_bytes;
 atomic64_t ev_dedup_shared, ev_dedup_created, ev_dedup_evicted;
 atomic64_t ev_reserve_wait, ev_reserve_busy;
 /* Residual E0463 diagnosis (A23): is an inode ever evicted with
  * unflushed data, and can a last-moment redirty fail to re-list it? */
 atomic64_t ev_evict_dirty, ev_evict_wb, ev_evict_residual;
 atomic64_t ev_dirty_noigrab, ev_dirty_relist, ev_dirty_closed;
 atomic64_t ev_lookup_open_err, ev_open_err, ev_stat_shrink_kept;
 /* Writeback frames whose pages went clean without a server ack:
  * beyond-EOF skips and single-run -EAGAIN (wb_finish trusts submit). */
 atomic64_t ev_wb_skip_eof, ev_wb_eagain_single, ev_wb_eagain_batch;
 /* Reader-side: server returned less than requested inside i_size (page
  * zero-filled and marked uptodate), or the read hit a fresh inode. */
 atomic64_t ev_read_short_in_size, ev_iget_new, ev_read_fresh;
/* Wait-first pressure evidence: aggregate per-operation wait time. */
 atomic64_t ev_pressure_waits, ev_pressure_wait_ms_total, ev_pressure_wait_ms_max;
 struct dentry *dbg_dir;
 struct proc_dir_entry *proc_dir;
 struct proc_dir_entry *proc_coherence;
 /* v0.3 cross-client coherence state (P0-2): when an exclusive mount is
  * recalled to SharedCoherent via /proc/dtfs-<mount_id>/coherence,
  * coherence_shared flips true so dcache, getattr, open, and release drop
  * single-writer assumptions without breaking the underlying server claim. */
 bool coherence_shared;
 u64 coherence_epoch;
 u64 coherence_flushed_epoch;
 struct mutex coherence_lock;
 struct work_struct coherence_inval_work;
 bool coherence_inval_initialized;
 atomic64_t coherence_inval_seq;
 atomic64_t ev_coherence_recalls;
 atomic64_t ev_coherence_inval;
 atomic64_t ev_coherence_inval_ino;
 atomic64_t ev_coherence_inval_all;
 atomic64_t ev_coherence_release_flush;
 /* Stats files find their mount through this list (never via inode-private
  * data), so an open stats fd cannot outlive the sbi.  The debugfs/procfs
  * directory is named after mount_id (random per mount), which also keeps
  * two concurrently loaded DTFS-derived modules from colliding on the same
  * directory name. */
 struct list_head mount_node;

 /* v0.3: mount-private live inode index & cursor sweeps (eliminates O(N^2)
  * s_inode_list_lock head-restarting soft lockups at 50M files). */
 struct xarray live_inodes;
 unsigned long reclaim_cursor;
 /* Optional idle page target. Only pool_watch advances this cursor. */
 u64 clean_page_target_bytes;
 unsigned long clean_page_cursor;
 atomic64_t clean_page_scans, clean_page_invalidated;
 unsigned long coherence_inval_cursor;

 /* v0.3: FUSE v2 steady-state memory model — bounded clean unopened LRU and
  * targeted 2s dentry/inode trimmer. */
 spinlock_t clean_lru_lock;
 struct list_head clean_lru;
 atomic64_t cached_dentries;
 struct delayed_work meta_trim_work;
 bool meta_trim_initialized;
 atomic64_t ev_meta_trim_pruned;
 atomic64_t ev_clean_listed_drops;

 /* v0.3: hard non-advisory limits, GCRA QoS, quotas, RCU prefix ACLs. */
 u64 max_dirty_bytes;
 u32 dirty_admit_ms;
 u32 max_inflight_rpcs;
 u64 max_inflight_bytes;
 atomic_t inflight_rpcs;
 atomic64_t inflight_bytes;
 wait_queue_head_t inflight_wait;
 u64 max_cached_inodes;
 u64 max_cached_dentries;
 u32 max_open_files;
 atomic_t open_files_live;
 u64 read_bytes_per_sec;
 u64 write_bytes_per_sec;
 u64 read_iops;
 u64 write_iops;
 u64 meta_iops;
 spinlock_t gcra_lock;
 struct dtfs_gcra gcra_read_iops;
 struct dtfs_gcra gcra_write_iops;
 struct dtfs_gcra gcra_meta_iops;
 struct dtfs_gcra gcra_read_bw;
 struct dtfs_gcra gcra_write_bw;
 u64 quota_bytes;
 u64 quota_inodes;
 struct dtfs_quota_index quota_files;
 struct dtfs_quota_index quota_nodes;
 struct mutex quota_lock;
 u64 quota_stamp;
 bool quota_probe_nodes;
 struct delayed_work quota_work;
 atomic64_t quota_probe_failed;
 atomic64_t quota_unresolved_inodes;
 atomic64_t quota_records;
 atomic64_t quota_record_bytes;
 u32 acl_mode;
 u32 acl_default;
 struct mutex acl_lock;
 struct dtfs_acl_table __rcu *acl_table;
 bool sha256_raw;

 /* v0.3: in-kernel zero-copy local transport (`-o transport=local`). */
 bool transport_local;
 const struct dtfs_local_transport_ops *local_ops;
 struct dtfs_local_session *local_sess;

 /* v0.3: observability counters + /sys/fs/dtfs/<id> + /proc/dtfs-<id>/{limits,acl}. */
 atomic64_t ev_wb_terminal_errors;
 atomic64_t ev_quota_denied;
 atomic64_t ev_open_files_denied;
 atomic64_t ev_dirty_hard_denied;
 atomic64_t ev_inflight_denied;
 atomic64_t ev_qos_throttled;
 atomic64_t ev_acl_denied;
 atomic64_t ev_acl_audited;
 atomic64_t ev_write_gen_wraps;
 struct kobject kobj;
 bool kobj_registered;
 struct completion kobj_unreg;
 struct proc_dir_entry *proc_limits;
 struct proc_dir_entry *proc_acl;
 spinlock_t local_coh_lock;
 u64 local_coh_inos[64];
 u32 local_coh_count;
 bool local_coh_full;
 bool local_coh_policy;
 struct work_struct local_coh_work;
 bool local_coh_initialized;
};
struct dtfs_dedup_entry {
 struct list_head node;
 struct list_head lru;
 u32 hash;
 u32 len;
 u32 cap;
 u64 content_id;
 unsigned char *data;
};

/* B01 sparse-hole: written-extent tracking for SEEK_DATA/SEEK_HOLE.
 * A per-inode map of the bytes this client wrote, page-granular, one bitmap
 * per 1 MiB chunk.  It is updated by every path that makes bytes "data"
 * (buffered write_begin/write_end, mmap page_mkwrite, the fallocate /
 * punch / zero / collapse / insert emulation) and by truncate, and never by
 * reads: a hole page populated by pread() carries zeros in the page cache
 * but is still a hole (answering from filemap_get_folio was the W8 defect).
 *
 * When ext_authoritative is set -- the inode was created empty by this
 * client or truncated to zero, so the map describes the whole file -- the
 * SEEK answers come from the map.  Otherwise the client falls back to the
 * server DTFS_LSEEK RPC, whose answer is deliberately conservative
 * (everything below EOF is data), so a hole is never invented.  The map is
 * bounded by the inode size and freed with the inode. */
#define DTFS_EXT_CHUNK_SHIFT 20
#define DTFS_EXT_CHUNK_BYTES (1ULL << DTFS_EXT_CHUNK_SHIFT)
#define DTFS_EXT_CHUNK_PAGES (1U << (DTFS_EXT_CHUNK_SHIFT - PAGE_SHIFT))
#define DTFS_EXT_CHUNK_LONGS BITS_TO_LONGS(DTFS_EXT_CHUNK_PAGES)
struct dtfs_ext_chunk {
 unsigned long bits[DTFS_EXT_CHUNK_LONGS];
 struct rcu_head rcu;
};
struct dtfs_inode {
 struct inode vfs;
 struct mutex wb_lock;
 struct xarray ext_chunks;   /* chunk index -> struct dtfs_ext_chunk */
 struct mutex ext_lock;
 bool ext_authoritative;
 /* A mark/clear allocation failed: the map no longer describes the file,
  * so SEEK must use the conservative server answer instead of inventing a
  * hole.  Cleared by reset (create / truncate to zero). */
 bool ext_degraded;
 /* Number of pages currently marked as data in ext_chunks (O(1) maintenance
  * in the set/clear helpers): st_blocks for an authoritative inode derives
  * from this, not from a per-stat walk of the bitmap tree (B07 ext4
  * allocated-blocks caliber, peer ruling 2026-11-21). */
 u64 ext_data_pages;
 u64 wb_fh, tmp_fh;
 /* H18: claim-grant epoch this inode was instantiated under.  After an
  * epoch move the server reuses ino numbers; a writeback that reopened the
  * ino would write this inode's pages into an unrelated file. */
 u64 epoch;
 /* Read-only handle that keeps the server-side inode alive while this VFS
  * inode is still referenced (overlayfs reopens the real file by ino after a
  * copy-up; the server reaps unlinked inodes at the last handle close).
  * Opened at rename-over of the target or parked from a closing fd, closed
  * at eviction.  Guarded by wb_lock. */
 u64 pin_fh;
 /* Handle of a currently open writable file on this inode.  Writeback frames
  * borrow it (no OPEN round trip for write+fsync+close workloads); races
  * with close surface as ESTALE and fall back to a private wb handle. */
 u64 live_fh;
 bool wb_stale;
 atomic64_t acl_charge;
 atomic64_t acl_access_charge;
 atomic64_t acl_default_charge;
 bool stale;                  /* DTFS_I_STALE: journal rejected / invalidated */
 int async_err;               /* pending async journal/writeback error */
 u32 wb_cap_retries;          /* bounded ENOSPC/EDQUOT retry counter */
 struct list_head clean_lru_node;
 bool on_clean_lru;
 bool live_inodes_registered;
 pgoff_t mapped_scan_index;
 pgoff_t clean_page_index;
 unsigned long last_touch_jiffies;
 /* Bumped on every content change (buffered/mmap write, truncate); rcache
  * entries carry the value from their fill and are rejected on mismatch, so
  * write paths never take the node-global rcache mutex.  Each instantiation
  * starts at a fresh node-wide range (dtfs_write_gen_seq), so entries that
  * outlived a previous incarnation can never compare equal. */
 atomic64_t write_gen;
 /* The value write_gen had at instantiation.  Equality means this inode
  * instance has had no local content write yet -- the digest engine's
  * "may serve the server's copy on an exclusive claim" rule (D01-C2
  * remount contract). */
 u64 write_gen_base;
 bool clientd_written;
 bool data_discarded;
 /* Set to 1 on brand-new 0-byte regular file creation; consumed atomically on
  * the first data-plane write so dtfs-clientd can safely skip RMW lookup. */
 atomic_t fresh_write_pending;
 struct dtfs_budget *budget;
 /* Dirty-inode list entry; the list holds one inode reference while linked. */
 struct list_head dirty_node;
 bool dirty_listed, dirty_warned;
 unsigned long dirty_since;
 /* D3 drain fairness: per-inode retry backoff used by the dirty worker when
  * one inode's writeback hits transient backpressure (private, never on the
  * wire).  Only touched by the worker that owns the list reference. */
 unsigned long wb_defer_until;
 unsigned int wb_fail_count;
 /* Exclusive-claim mounts only: security.capability was looked up once and
  * found absent.  The VFS probes it on every buffered write
  * (file_remove_privs -> security_inode_need_killpriv); answering locally
  * keeps write(2) free of network I/O.  Cleared by any xattr set/remove
  * through this mount. */
 bool nocaps;
 /* Exclusive-claim mounts only: bitmap of trusted.overlay.* names this inode
  * was asked for and does not have (bit index into dtfs_ovl_xattr_names).
  * Overlayfs probes these on every lookup/copy-up; one authoritative ENODATA
  * per name is enough while this mount is the only writer.  Any xattr
  * set/remove through this mount clears the whole bitmap. */
 u32 ovl_absent;
 /* Speed mode（独占 + fsync=memory）的只读句柄池：首个 O_RDONLY open 建一次
  * 服务端句柄，其后所有只读 open 复用（read_fh_refs 记借用数），evict 时关闭。
  * installed/discarded under wb_lock; the fast get is lock-free (K2/K3). */
 u64 read_fh;
 u32 read_fh_refs;
 /* Lease-expiry read-handle refresh: a by-ino repair that came back ENOENT
  * (unlinked/reaped inode) must surface once per inode instead of driving
  * one OPEN per page.  jiffies deadline; guarded by wb_lock. */
 unsigned long read_fh_enoent_until;
 /* Feature 1 (Bazel digest xattr): asynchronous SHA256 producer state and
  * the local (ino, write_gen, size, mtime)->digest cache.  digest_valid is
  * cleared on the first dirtying write; the producer re-arms once the
  * inode is settled again.  digest_scheduled and digest_node are guarded by
  * sbi->digest_list_lock; the work holds one inode reference. */
 struct mutex digest_lock;
 struct delayed_work digest_work;
 struct list_head digest_node;
 bool digest_scheduled;
 bool digest_valid;
 u64 digest_gen;
 u64 digest_size;
 struct timespec64 digest_mtime;
 u8 digest[32];
 /* Lazy PRD revision: the over-cap verdict is cached per (ino, size) for a
  * short window so repeat getxattr probes never retry a doomed hash. */
 u64 digest_oversize_size;
 unsigned long digest_oversize_until;
 /* Open files with FMODE_WRITE; the producer only runs at zero. */
 atomic_t open_writers;
 /* Directory prefetch (speed mode): set once a READDIR-based sibling
  * prefetch was queued for this directory, so each cold directory pays at
  * most one prefetch.  Cleared never; dies with the inode. */
 bool dir_prefetched;
 /* ---- local-first metadata state ---- */
 /* 0.1.5: per-inode mtime authority & total-order generation so delayed
  * writeback and local write_end/utimensat never reorder or clobber mtime. */
 spinlock_t mtime_lock;
 u64 mtime_gen;
 bool mtime_dirty;
 u64 attr_seq;
 /* Journal sequence of this inode's CREATE record; data RPCs referencing a
  * client-created ino wait until that record has been applied server-side. */
 u64 create_seq;
 bool ino_local;             /* allocated from the client lease */
 char *local_target;         /* symlink target for locally created links */
 u32 local_target_len;
 struct mutex dir_snap_lock; /* builds dir_entries */
 struct list_head dir_entries;
 u32 n_dir_entries;
 /* B14: name -> entry index for large directories.  The plain list walk
  * made create/link/unlink/lookup O(n) per operation (~n^2 for a
  * million-entry directory), which no gate bound can absorb; the index is
  * built lazily past DTFS_DIR_HASH_MIN entries and kept until eviction.
  * a NULL dir_hash means no index (small directories keep the list);
  * once built, the mask is at least DTFS_DIR_HASH_MIN - 1. */
 struct hlist_head *dir_hash;
 u32 dir_hash_mask;
 u64 dir_entry_cost;
 bool dir_remote;  /* snapshot no longer fits, use server cookies until eviction */
 bool dir_snapped;
 /* G11 W1: when the snapshot was built; a shared mount trusts it only
  * within the compat TTL (another writer may change the directory), an
  * exclusive mount keeps it until an explicit invalidation. */
 unsigned long dir_snap_jiffies;
 u64 dir_snap_epoch;
 /* A11-C4 readdir cursor: the last entry dir_emit() consumed and the
  * ctx->pos it was consumed at.  Valid only while dir_gen is unchanged;
  * every snapshot add/remove bumps dir_gen, so a freed node can never be
  * resumed from.  Without the cursor each getdents(2) call rescanned
  * dir_entries from its head: O(N^2/entries_per_call) for a walk (1M
  * entries at the A11 4 KiB buffer = 7813 calls x ~500k skips = 223 s
  * measured, ext4 0.98 s). */
 u64 dir_gen;
 u64 scan_cookie;
 u64 scan_gen;
 struct list_head *scan_hint;
 struct list_head local_xattrs;
 /* G11 W2 dirty staging: page index -> struct dtfs_stage_ent (one entry per
  * staged batch).  A staged page stays readable from the staging area after
  * its page-cache page is reclaimed; a newer write cancels the slot. */
 struct xarray stage_pages;
 /* The drain lane currently uploads a staged batch of this inode: fresh
  * writeback frames of the inode must not overtake it (send-order rule). */
 atomic_t stage_inflight;
 /* G11 W7 (thaw recovery): >0 while a BOOKKEEPING re-dirty runs (a frame
  * deferred/failed by the order gate, reclaim, stop-path redirty).  Such a
  * re-dirty carries no newer content, so it must not cancel the page's
  * staged slot -- cancelling there destroys the staged batch, re-dirties
  * the pages and loops (the thaw never converged: cancel/re-stage churn
  * with zero server acks).  Real writes cancel via write_end/dirty_folio
  * without this marker. */
 atomic_t stage_no_cancel;
 /* Set by the dirty worker around filemap_fdatawrite(): marks the async
  * background writeback lane (the only lane that may move pages to the
  * staging area, and the lane that may use the async frame pipeline).
  * Sync/barrier paths never carry it. */
 atomic_t wb_background;
 /* Open struct file count on this inode (every dtfs_file_open/release pair).
  * With i_dentry this is the reachability test for discarding the dirty
  * pages of unlinked inodes: POSIX drops the data once the last name, the
  * last open file and every dentry alias are gone. */
 atomic_t open_refs;
 /* v0.3 cross-client coherence (P0-2): last observed remote content generation
  * from DTFS_GETATTR_FLAG_GEN (0 = unknown), and sweep marker for bounded
  * inval_all clean-cache sweeps. */
 u64 server_gen;
 u64 inval_seq;
};
struct dtfs_file { u64 fh; bool borrowed; bool counted_open; };
static inline struct dtfs_sb *DTFS_SB(struct super_block *sb) { return sb->s_fs_info; }
static inline struct dtfs_inode *DTFS_I(struct inode *inode) { return container_of(inode, struct dtfs_inode, vfs); }
/* True iff this mount currently operates on the single-writer fast path
 * (exclusive claim granted AND not recalled to shared coherence mode). */
static inline bool dtfs_is_single_writer(const struct dtfs_sb *sbi)
{
 return sbi && READ_ONCE(sbi->claim_done) && READ_ONCE(sbi->claim_exclusive) &&
        !READ_ONCE(sbi->coherence_shared);
}
#endif
