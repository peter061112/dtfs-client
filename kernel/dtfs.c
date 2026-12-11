// SPDX-License-Identifier: GPL-2.0-only
/* DTFS native network filesystem for Linux 5.15.
 * All filesystem RPC is issued by kernel TCP sockets. No FUSE/user daemon path.
 * Modules are built offline and must only be loaded on dedicated Spot nodes.
 */
#include <linux/module.h>
#include <linux/random.h>
#include <linux/log2.h>
#include <linux/fs.h>
#include <linux/file.h>
#include <linux/fs_context.h>
#include <linux/inet.h>
#include <linux/in.h>
#include <linux/slab.h>
#include <linux/vmalloc.h>
#include <linux/uio.h>
#include <linux/pagemap.h>
#include <linux/highmem.h>
#include <linux/writeback.h>
#include <linux/backing-dev.h>
#include <linux/mm.h>
#include <linux/hrtimer.h>
#include <linux/sched/signal.h>
#include <linux/pid_namespace.h>
#include <linux/statfs.h>
#include <linux/seq_file.h>
#include <linux/namei.h>
#include <linux/xattr.h>
#include <linux/crypto.h>
#include <crypto/hash.h>
#include <crypto/sha2.h>
#include <linux/posix_acl.h>
#include <linux/posix_acl_xattr.h>
#include <linux/iversion.h>
#include <linux/mount.h>
#include <linux/debugfs.h>
#include <linux/seq_file.h>
#include <linux/sockptr.h>
#include <linux/completion.h>
#include <linux/ktime.h>
#include <linux/mm.h>
#include <linux/crc32.h>
#include <linux/xxhash.h>
#include <linux/hash.h>
#include <linux/dcache.h>
#include <linux/stringhash.h>
#include <linux/bitmap.h>
#include <linux/xarray.h>
#include <linux/delay.h>
#include <linux/proc_fs.h>
#include <linux/uaccess.h>
#include <linux/falloc.h>
#include <linux/exportfs.h>
#include <linux/bvec.h>
#include <linux/filelock.h>
#include <linux/splice.h>
#include <linux/kobject.h>
#include <linux/sysfs.h>
#include <linux/netdevice.h>
#include <linux/ethtool.h>
#include <linux/rtnetlink.h>
#include <net/sock.h>
#include <net/net_namespace.h>
#include <net/tcp.h>
#include <asm/unaligned.h>
#include "dtfs.h"

/* Largest page run a single DTFS_WRITE/WRITE_BATCH frame may carry.  Sized
 * for the negotiated 4 MiB frame ceiling; the mount's resolved frame limit
 * (dtfs_wb_frame_max) is always <= this. */
#define DTFS_WB_MAX_PAGES (DTFS_WRITE_FRAME_MAX / PAGE_SIZE)
/* W2: the write-frame ceiling actually allowed on the wire.  Only a server
 * that granted DTFS_CAP_WRITE_FRAME_4M may receive frames above the legacy
 * DTFS_MAX_PAYLOAD, so without the grant this is 1 MiB no matter what the
 * mount knob says (never send an unnegotiated larger frame).  The grant is
 * per mount and refreshed on every (re)connect; a shrink back to 1 MiB is
 * handled by re-collecting oversized frames in dtfs_submit_frame(). */
static inline struct dtfs_slot_pool *dtfs_data_pool(struct dtfs_sb *sbi)
{
 return (sbi->has_data_channel && sbi->data_slots) ? sbi->data_slots
                                                   : &sbi->ctrl_pool;
}
static inline bool dtfs_stateless_data(const struct dtfs_sb *sbi)
{
 return sbi && sbi->has_data_channel &&
        (READ_ONCE(sbi->data_caps) & DTFS_CAP_STATELESS_DATA);
}
static inline size_t dtfs_wb_frame_max(struct dtfs_sb *sbi)
{
 u32 caps = sbi->has_data_channel ? READ_ONCE(sbi->data_caps)
                                  : READ_ONCE(sbi->caps_granted);

 if (sbi->wb_frame_bytes <= DTFS_MAX_PAYLOAD)
  return DTFS_MAX_PAYLOAD;
 if (caps & DTFS_CAP_WRITE_FRAME_4M)
  return sbi->wb_frame_bytes;
 return DTFS_MAX_PAYLOAD;
}
/* The request-side payload ceiling for one opcode: only the write frames may
 * ride the negotiated geometry; every other frame keeps the frozen 1 MiB
 * control-frame limit (read replies and records are unchanged). */
static inline size_t dtfs_frame_max(struct dtfs_sb *sbi, unsigned int op)
{
 if (op == DTFS_WRITE || op == DTFS_WRITE_BATCH)
  return dtfs_wb_frame_max(sbi);
 return DTFS_MAX_PAYLOAD;
}
/* Mount prefetch (PF-4 stage 2, prd/mount-prefetch.md §7). These are the
 * client-declared budgets; the server clamps each to its own cap. */
#define DTFS_PREFETCH_WAIT_MS_DEFAULT 1500U
#define DTFS_PREFETCH_WAIT_MS_MAX 5000U
#define DTFS_PREFETCH_MAX_CHUNKS 4096U
#define DTFS_PREFETCH_MAX_DIRS 64ULL
#define DTFS_PREFETCH_MAX_ENTRIES 65536ULL
#define DTFS_PREFETCH_MAX_META_BYTES (4ULL << 20)
#define DTFS_PREFETCH_MAX_FILES 128ULL
#define DTFS_PREFETCH_MAX_FILE_BYTES (4ULL << 20)
#define DTFS_PREFETCH_MAX_BLOB_BYTES (32ULL << 20)
#define DTFS_PREFETCH_BLOB_HARD_CAP (256ULL << 20)
#define DTFS_PREFETCH_FRAME_BYTES (256U << 10)
#define DTFS_PREFETCH_MIN_RECENT 2U
/* Readahead window (pages) used to warm one hot file.  The VFS clamps each
 * sync-readahead window to the file's page count, so this size alone cannot
 * keep small files above ra_random_max; dtfs_readahead() exempts the
 * prefetch warm task from the random-miss decline instead. */
#define DTFS_PREFETCH_RA_WINDOW 32UL
/* Total wall-clock budget for one background prefetch walk (directory
 * chunks + hot-file warming).  The walk is advisory: past this deadline the
 * worker stops at the next boundary, releases the mount waiter and counts
 * prefetch_aborted/prefetch_degraded instead of chasing a dead or paused
 * transport for the lifetime of the mount.  Runtime-writable so a VM window
 * can force the deadline path with a small value. */
#define DTFS_PREFETCH_BUDGET_MS_DEFAULT 60000U
#define DTFS_PREFETCH_BUDGET_MS_MIN 100U
#define DTFS_PREFETCH_BUDGET_MS_MAX 600000U
static uint dtfs_prefetch_budget_ms = DTFS_PREFETCH_BUDGET_MS_DEFAULT;
module_param_named(prefetch_budget_ms, dtfs_prefetch_budget_ms, uint, 0644);
MODULE_PARM_DESC(prefetch_budget_ms, "total mount-prefetch walk budget in ms (clamped 100..600000, default 60000)");

static uint dtfs_read_workers = DTFS_READ_WORKERS;
module_param_named(read_workers, dtfs_read_workers, uint, 0644);
MODULE_PARM_DESC(read_workers, "concurrent READ_BATCH cohort workers (1..16)");
/* Readahead windows of at most this many pages are random-access misses in
 * practice (the VFS asks for a single page via do_page_cache_ra, or a small
 * init window); declining them routes the fault through the READ_BATCH
 * cohort so concurrent 4 KiB misses share one server op.  Sequential streams
 * grow the window past this within two reads.  0 restores the old
 * "readahead serves every miss" behaviour. */
static uint dtfs_ra_random_max = 8;
module_param_named(ra_random_max, dtfs_ra_random_max, uint, 0644);
MODULE_PARM_DESC(ra_random_max, "windows <= this many pages are declined to the read cohort (0 disables)");
/* P0 fix (2026-11-16): test-only injection for the dirty-folio tracking
 * failure path (test_dirty_track_fail -> mapping EIO + unload-unsafe +
 * self-pin). 0444: set at insmod time only, never at run time; the
 * unload-unsafe log carries site=dirty_folio_track_test so an injected run
 * is distinguishable from a real one. Never set on a production node. */
static bool dtfs_param_dirty_track_fail;
module_param_named(test_dirty_track_fail, dtfs_param_dirty_track_fail, bool, 0444);
MODULE_PARM_DESC(test_dirty_track_fail, "test-only: force dirty_folio tracking failure (unload-unsafe path)");
/* H3 (static audit 2026-11-18): test-only injection for the local-lookup
 * GETATTR path.  When nonzero the refresh GETATTR fails with this errno
 * (positive, e.g. 5=EIO) without an RPC, so the K4 A24 gate can prove the
 * client surfaces the error instead of instantiating an inode from the
 * creation-time snapshot.  0444: insmod time only, never a production node. */
static uint dtfs_param_test_lookup_local_err;
module_param_named(test_lookup_local_err, dtfs_param_test_lookup_local_err, uint, 0444);
MODULE_PARM_DESC(test_lookup_local_err, "test-only: local-lookup GETATTR fails with this errno (H3 A24 gate)");
/* A11-C4 (2026-11-20): on an exclusive claim every stat is local
 * (generic_fillattr, no RPC), and the per-call ns timing around it cost two
 * ktime_get() and two atomic64 ops per stat -- ~3-5% of the whole warm stat
 * leg at the 1M scale.  getattr_local still counts every call
 * unconditionally (the metadata lane's proof that stat is not silently
 * issuing RPCs); the getattr_local_ns accumulator is only maintained when
 * this diagnostic knob is on. */
static bool dtfs_param_getattr_ns_stats;
module_param_named(getattr_ns_stats, dtfs_param_getattr_ns_stats, bool, 0644);
MODULE_PARM_DESC(getattr_ns_stats, "time the exclusive-claim local getattr path into getattr_local_ns (default off: ~3-5% of the A11 warm stat leg)");
/* G14 test-only injection: make the next N writeback handle OPENs behave as
 * if the server's handle index returned EMFILE (arm the sb backoff, count,
 * return the transient errno) without any RPC.  Lets close_race_probe.py
 * verify deterministically that a capacity episode keeps pages dirty and
 * never poisons the mapping. 0444: insmod time only; never on production. */
static unsigned int dtfs_param_open_emfile_n;
module_param_named(test_open_emfile_n, dtfs_param_open_emfile_n, uint, 0444);
MODULE_PARM_DESC(test_open_emfile_n, "test-only: next N writeback OPENs report EMFILE (G14 transient-path test)");
/* G11 W2 test-only injection: make the dirty worker divert every background
 * frame to the disk staging lane regardless of network congestion, so the VM
 * gate can exercise staging deterministically (capacity, reads from staging,
 * FIFO drain, remount discard, fsync barrier). 0444: insmod time only. */
static bool dtfs_param_stage_force;
module_param_named(test_stage_force, dtfs_param_stage_force, bool, 0444);
MODULE_PARM_DESC(test_stage_force, "test-only: stage background dirty frames regardless of network congestion");
/* G11 W2 test-only injection: hold the background reservoir lane so staged
 * bytes stay until an explicit barrier (fsync/close/syncfs/umount) drains
 * them; the VM gate uses this to observe staged state deterministically.
 * Runtime-writable (0644) so the gate can toggle it between phases. */
static bool dtfs_param_stage_nodrain;
module_param_named(test_stage_nodrain, dtfs_param_stage_nodrain, bool, 0644);
MODULE_PARM_DESC(test_stage_nodrain, "test-only: hold the background staging drain lane (explicit barriers still drain)");
/* A20: node-level shared resource pool (module singleton).  Cap is fixed at
 * module load from pool_percent of RAM (or pool_bytes when nonzero). */
static struct dtfs_pool dtfs_pool;
/* Node-level source for per-inode write generations.  rcache entries outlive
 * inode eviction, so a re-instantiated inode must not restart its generation
 * at a value an old entry could still carry (a collision would serve
 * pre-eviction bytes).  v0.3 uses DTFS_WRITE_GEN_STRIDE = 2^24 (from
 * dtf1_proto.h): 2^40 (~1.09T) incarnations before wrap, and wraparound
 * cleanly invalidates rcache + disk cache and bumps dedup_epoch. */
static atomic64_t dtfs_write_gen_seq = ATOMIC64_INIT(0);
static struct kset *dtfs_sysfs_kset;
/* Self-pin (P0-B): the first successful mount takes one module reference
 * and only a clean last unmount returns it. Any unload-unsafe state keeps
 * the pin, so rmmod fails with EBUSY and the module's .rodata (dtfs_aops)
 * stays mapped for any leaked page. Protected by dtfs_pool.lock. */
static bool dtfs_module_pinned;
/* P0 fix: a fatal teardown state was observed (a dirty folio without its
 * tracking reference, or a drain that left residue). After this the module
 * must not be unloaded: the unload gate keeps a self-pin (section B) and
 * dtfs_exit prints it for the window scripts. */
static bool dtfs_param_slot_scale_enable = true;
module_param_named(slot_scale_enable, dtfs_param_slot_scale_enable, bool, 0644);
MODULE_PARM_DESC(slot_scale_enable, "adaptive client slot scaling from 1 up to rpc_slots on verified benefit (default on)");
static uint dtfs_param_slot_idle_ms = 10000U;
module_param_named(slot_idle_ms, dtfs_param_slot_idle_ms, uint, 0644);
MODULE_PARM_DESC(slot_idle_ms, "idle ms before shrinking a surplus client connection back toward 1 (clamped 200..600000, default 10000)");
static uint dtfs_param_slot_gain_pct = 15U;
module_param_named(slot_gain_pct, dtfs_param_slot_gain_pct, uint, 0644);
MODULE_PARM_DESC(slot_gain_pct, "minimum realized throughput/latency improvement percent required to retain a probed slot (5..100, default 15)");
static uint dtfs_param_slot_ctrl_streak = 16U;
module_param_named(slot_ctrl_streak_max, dtfs_param_slot_ctrl_streak, uint, 0644);
MODULE_PARM_DESC(slot_ctrl_streak_max, "maximum consecutive control/urgent preemptions over queued bulk RPCs before yielding one slot (1..256, default 16)");
static atomic_t dtfs_unload_unsafe = ATOMIC_INIT(0);
static atomic_t dtfs_unload_unsafe_global = ATOMIC_INIT(0);
static void dtfs_mark_unload_unsafe(struct dtfs_sb *sbi, const char *site,
                                    unsigned long ino)
{
 bool first_mount = false;

 if (sbi && sbi->budget)
  first_mount = (atomic_cmpxchg(&sbi->budget->unsafe, 0, 1) == 0);
 else
  first_mount = (atomic_cmpxchg(&dtfs_unload_unsafe_global, 0, 1) == 0);
 if (atomic_cmpxchg(&dtfs_unload_unsafe, 0, 1) == 0 || first_mount) {
  pr_err("dtfs: UNLOAD UNSAFE site=%s ino=%lu mount_id=%llu\n", site, ino,
         sbi ? sbi->mount_id : 0ULL);
  WARN_ONCE(1, "dtfs: unload-unsafe state observed; keep the module loaded until reboot\n");
 }
}
static uint dtfs_pool_percent = 10;
module_param_named(pool_percent, dtfs_pool_percent, uint, 0444);
MODULE_PARM_DESC(pool_percent, "node pool cap as percent of RAM (1..90, default 10)");
static ulong dtfs_pool_bytes;
module_param_named(pool_bytes, dtfs_pool_bytes, ulong, 0444);
MODULE_PARM_DESC(pool_bytes, "absolute node pool cap in bytes (0 = pool_percent of RAM)");
/* Phase 4 node-level local-disk read cache (prd/local-disk-cache.md, design
 * frozen in 1a8e9aa24).  These parameters are the node-level defaults and the
 * TOTAL switch: cache_disk_enable=0 rejects every cache_disk_* mount option
 * instead of silently ignoring it.  Mounts may override path/bytes/percent/
 * verify (cache_disk_path=, cache_disk_bytes=, cache_disk_percent=,
 * cache_disk_verify=); min_free_bytes and block_bytes stay node-wide.  All
 * values are frozen at load, like the pool cap. */
static bool dtfs_cache_disk_enable;
module_param_named(cache_disk_enable, dtfs_cache_disk_enable, bool, 0444);
MODULE_PARM_DESC(cache_disk_enable, "node local-disk read cache total switch (default off)");
static char *dtfs_cache_disk_path;
module_param_named(cache_disk_path, dtfs_cache_disk_path, charp, 0444);
MODULE_PARM_DESC(cache_disk_path, "node default absolute cache root, pre-created by the mount helper");
static unsigned long long dtfs_cache_disk_bytes;
module_param_named(cache_disk_bytes, dtfs_cache_disk_bytes, ullong, 0444);
MODULE_PARM_DESC(cache_disk_bytes, "node default absolute cap in bytes (0 = cache_disk_percent of the fs)");
static uint dtfs_cache_disk_percent = DTFS_CDISK_PERCENT_DEFAULT;
module_param_named(cache_disk_percent, dtfs_cache_disk_percent, uint, 0444);
MODULE_PARM_DESC(cache_disk_percent, "node default cap as percent of the backing fs (1..90, default 50)");
static unsigned long long dtfs_cache_disk_min_free =
 DTFS_CDISK_MIN_FREE_DEFAULT;
module_param_named(cache_disk_min_free_bytes, dtfs_cache_disk_min_free, ullong, 0444);
MODULE_PARM_DESC(cache_disk_min_free_bytes, "free-space floor kept for the node (default 1 GiB)");
static unsigned long long dtfs_cache_disk_block =
 DTFS_CDISK_BLOCK_DEFAULT;
module_param_named(cache_disk_block_bytes, dtfs_cache_disk_block, ullong, 0444);
MODULE_PARM_DESC(cache_disk_block_bytes, "per-entry byte cap (power of two, 4 KiB..64 MiB, default 1 MiB)");
/* GAP-G7: bounded wait for a disk-tier hit read before the read falls back
 * to the network; consecutive timeouts trip the health gate (bypass + probe
 * recovery).  0 keeps the historical "wait for the disk" meaning but is still
 * capped at the transport budget (DTFS_TIMEOUT): the read path never takes an
 * unbounded uninterruptible wait (B10 w16). */
static uint dtfs_cache_disk_deadline_ms = 50;
module_param_named(cache_disk_deadline_ms, dtfs_cache_disk_deadline_ms, uint, 0644);
MODULE_PARM_DESC(cache_disk_deadline_ms, "GAP-G7 bounded disk-hit wait in ms (0=transport budget, default 50)");
/* G11 W2 isolated-writeback dirty staging (prd/local-disk-cache.md A04).
 * When the cache disk is enabled, dirty frames beyond the network lane's
 * immediate window may be copied under <cache_disk>/dirty/<mount>/ so their
 * pages go clean (reclaimable) while remaining readable; the drain lane
 * uploads them FIFO once the network is idle.  These are the node-level
 * defaults; mounts override the capacity with cache_disk_dirty_bytes= and
 * cache_disk_dirty=on|off.  Staging is volatile: it never extends fsync or
 * close durability and every remount discards the namespace. */
static bool dtfs_cache_disk_dirty_enable = true;
module_param_named(cache_disk_dirty_enable, dtfs_cache_disk_dirty_enable, bool, 0444);
MODULE_PARM_DESC(cache_disk_dirty_enable, "enable dirty-data staging when cache_disk_enable is on (default on)");
static unsigned long long dtfs_cache_disk_dirty_bytes;
module_param_named(cache_disk_dirty_bytes, dtfs_cache_disk_dirty_bytes, ullong, 0444);
MODULE_PARM_DESC(cache_disk_dirty_bytes, "node default staging cap in bytes (0 = auto: quarter of the cache disk, capped at 1 GiB)");
static unsigned long long dtfs_cache_disk_dirty_mem_bytes = 32ULL << 20;
module_param_named(cache_disk_dirty_mem_bytes, dtfs_cache_disk_dirty_mem_bytes, ullong, 0444);
MODULE_PARM_DESC(cache_disk_dirty_mem_bytes, "bound on not-yet-persisted staged payload in bytes (default 32 MiB)");
static uint dtfs_cache_disk_dirty_window_bytes = 4U << 20;
module_param_named(cache_disk_dirty_window_bytes, dtfs_cache_disk_dirty_window_bytes, uint, 0644);
MODULE_PARM_DESC(cache_disk_dirty_window_bytes, "network in-flight bytes above which the disk lane absorbs dirty frames (default 4 MiB)");
static uint dtfs_cache_disk_dirty_gate_ms = DTFS_STAGE_GATE_COOLDOWN_MS;
module_param_named(cache_disk_dirty_gate_ms, dtfs_cache_disk_dirty_gate_ms, uint, 0644);
MODULE_PARM_DESC(cache_disk_dirty_gate_ms, "staging pause after a payload write failure, ms (default 5000)");
/* G11 W4 send-stall demotion (A04 net-frozen shape, 2026-11-19): a frozen
 * peer (SIGSTOPped proxy, black-holed TCP) neither errors nor acks, so
 * frames sit in flight for a full RPC deadline.  When in-flight writeback
 * bytes cross the demote threshold and no frame has been acknowledged for
 * the stall window, background frames (queued or about to send) are moved
 * to the staging lane instead: pages go clean/readable locally and the
 * staged batches drain FIFO once the peer answers again.  New writeback RPC
 * deadlines are capped to the stall window while the demotion window is
 * armed, so a frozen lane fails fast (bounded) rather than 30 s per frame. */
static uint dtfs_cache_disk_dirty_stall_ms = 2000;
module_param_named(cache_disk_dirty_stall_ms, dtfs_cache_disk_dirty_stall_ms, uint, 0644);
MODULE_PARM_DESC(cache_disk_dirty_stall_ms, "no-ack window with in-flight frames that arms staging demotion, ms (default 2000)");
/* B01-C1 / v0.3 memory model: how long a positive file dentry keeps its cache
 * slot after its last instantiation/lookup (default 2000 ms, matching FUSE v2
 * steady-state 2s active dentry/inode trimmer). */
static uint dtfs_dentry_grace_ms = 2000;
module_param_named(dentry_grace_ms, dtfs_dentry_grace_ms, uint, 0644);
MODULE_PARM_DESC(dentry_grace_ms, "metadata grace window before a positive file dentry may be dropped, ms (default 2000)");
static uint dtfs_journal_admit_ms = DTFS_JOURNAL_ADMIT_MS_DEFAULT;
module_param_named(journal_admit_ms, dtfs_journal_admit_ms, uint, 0644);
MODULE_PARM_DESC(journal_admit_ms, "max bounded wait for journal backpressure before -EBUSY, ms (default 30000)");
static uint dtfs_cache_disk_dirty_demote_window_ms = 30000;
module_param_named(cache_disk_dirty_demote_window_ms, dtfs_cache_disk_dirty_demote_window_ms, uint, 0644);
MODULE_PARM_DESC(cache_disk_dirty_demote_window_ms, "how long a send-stall demotion window stays armed, ms (default 30000)");
static unsigned long long dtfs_cache_disk_dirty_demote_bytes = 4ULL << 20;
module_param_named(cache_disk_dirty_demote_bytes, dtfs_cache_disk_dirty_demote_bytes, ullong, 0644);
MODULE_PARM_DESC(cache_disk_dirty_demote_bytes, "in-flight writeback bytes that count as a send stall (default 4 MiB)");
/* G11 W5 (A04-C3 both-frozen bounded failure, 2026-11-19): when the cache
 * disk is parked (dm-suspend) the persist worker never completes, the
 * staging memory cap fills and new dirty tails fall back to the (also
 * frozen) network lane.  A buffered write whose page budget cannot be
 * satisfied must then give up with a retryable -EBUSY instead of sleeping
 * out pressure_wait_ms: detect "persist lane queued but no completion for
 * persist_stall_ms" and fail fast (one forced reclaim first, like the
 * drain-STALLED path).  dirty_write_fail_ms additionally caps one
 * write_begin's total admission+budget wait so a foreground write stays
 * bounded well inside the A04 gate's 150 s window. */
static uint dtfs_cache_disk_dirty_persist_stall_ms = 5000;
module_param_named(cache_disk_dirty_persist_stall_ms, dtfs_cache_disk_dirty_persist_stall_ms, uint, 0644);
MODULE_PARM_DESC(cache_disk_dirty_persist_stall_ms, "no persist-completion window before staging persists count as stalled (default 5000)");
static uint dtfs_dirty_write_fail_ms = 60000;
module_param_named(dirty_write_fail_ms, dtfs_dirty_write_fail_ms, uint, 0644);
MODULE_PARM_DESC(dirty_write_fail_ms, "max total wait of one buffered write_begin before retryable -EBUSY (default 60000)");
/* G11 W6 (B01 real-node throughput, 2026-11-19): the mount cap pays for the
 * page cache first.  The transport (slots x socket buffers) and the node
 * caches are tuning costs; with --cache-bytes 256MiB and the default 32
 * slots the fitter used to leave only ~54 MiB of page budget (32 slots x
 * 2 MiB socket buffers), so a 64 MiB sequential write ran into the budget
 * and paced at the writeback/reclaim rate instead of page-cache speed
 * (field: 84 MB/s vs ext4 2190 MB/s).  Keep at least this percentage of
 * the cap for pages; the fitting loop shrinks socket buffers, slots and
 * then the node caches to make room. */
static uint dtfs_page_budget_floor_pct = 50;
module_param_named(page_budget_floor_pct, dtfs_page_budget_floor_pct, uint, 0644);
MODULE_PARM_DESC(page_budget_floor_pct, "minimum page-cache share of cache_bytes in percent (default 50)");
static int dtfs_param_stage_persist_stall;
module_param_named(test_stage_persist_stall, dtfs_param_stage_persist_stall, int, 0644);
MODULE_PARM_DESC(test_stage_persist_stall, "test injection: park staging persist jobs (emulates a suspended cache disk)");
static int dtfs_cache_disk_module_config(struct dtfs_cdisk_config *cfg)
{
 struct dtfs_cdisk_config check;

 cfg->enabled = dtfs_cache_disk_enable;
 cfg->verify = true;
 cfg->percent = dtfs_cache_disk_percent;
 cfg->bytes = dtfs_cache_disk_bytes;
 cfg->min_free_bytes = dtfs_cache_disk_min_free;
 cfg->block_bytes = dtfs_cache_disk_block;
 cfg->path = dtfs_cache_disk_path;
 /* Load-time validation cannot demand the path: mounts may supply their own
  * cache_disk_path= override.  Every mount re-validates with enabled=true. */
 check = *cfg;
 check.enabled = false;
 return dtfs_cdisk_validate(&check);
}
static uint dtfs_read_batch_max = DTFS_BATCH_MAX_ITEMS;
module_param_named(read_batch_max, dtfs_read_batch_max, uint, 0644);
MODULE_PARM_DESC(read_batch_max, "requests coalesced per READ_BATCH (1..32)");
/* Rank 10 (A10): cap how many queued READ requests one cohort worker takes
 * per run.  The old whole-queue splice let the first worker to wake own
 * every queued request while the other workers woke to an empty queue --
 * a read burst collapsed onto one serial RPC stream.  With the cap the
 * siblings each take a share and the READ frames go out concurrently.
 * 0 restores the whole-queue splice. */
static uint dtfs_read_splice_max = DTFS_BATCH_MAX_ITEMS;
module_param_named(read_splice_max, dtfs_read_splice_max, uint, 0644);
MODULE_PARM_DESC(read_splice_max, "max queued READ requests one worker drains per run (0 = whole queue, default 32)");
/* B10 w16: after a READ exchange burns the full transport budget (DTFS_TIMEOUT)
 * with no successful READ reply in that window, the read plane is latched dead
 * and cold reads fail fast with -EIO for this long instead of paying another
 * transport budget per page.  Any successful READ reply clears the latch;
 * 0 disables the fast-fail (reads then keep their per-request transport
 * budget). */
#define DTFS_READ_PLANE_DEAD_MS_DEFAULT 30000U
#define DTFS_READ_PLANE_DEAD_MS_MIN 1000U
#define DTFS_READ_PLANE_DEAD_MS_MAX 600000U
static uint dtfs_read_plane_dead_ms = DTFS_READ_PLANE_DEAD_MS_DEFAULT;
module_param_named(read_plane_dead_ms, dtfs_read_plane_dead_ms, uint, 0644);
MODULE_PARM_DESC(read_plane_dead_ms, "read plane dead fast-fail window in ms (0=disabled, default 30000)");
static uint dtfs_lookup_batch_param = 1;
module_param_named(lookup_batch, dtfs_lookup_batch_param, uint, 0644);
MODULE_PARM_DESC(lookup_batch, "coalesce plain lookups into LOOKUP_BATCH(40) (0 disables)");
static uint dtfs_dirty_workers = DTFS_DIRTY_WORKERS;
module_param_named(dirty_workers, dtfs_dirty_workers, uint, 0644);
MODULE_PARM_DESC(dirty_workers, "sharded dirty writeback workers (1..16)");
/* W2 write-frame geometry (2026-11-20, A10-C1 §3/§6): the writeback drain
 * rate is frame_bytes x in_flight / frame_RTT.  With the legacy 1 MiB frame,
 * ~4 frames in flight and a 9.84 ms service time the drain measured
 * 0.084x baseline; 4 MiB frames move the same depth to ~0.71x.  This is the
 * node-level default for the per-mount `writeback_frame_bytes` option and
 * the ceiling for the negotiated frame (DTFS_CAP_WRITE_FRAME_4M).  Values
 * are clamped to [DTFS_MAX_PAYLOAD, DTFS_WRITE_FRAME_MAX] and to PAGE_SIZE
 * multiples; the default keeps the legacy 1 MiB frame and the legacy slot
 * memory (32 x 1 MiB), while 4 MiB frames cost 32 x 4 MiB = 128 MiB of a
 * 512 MiB mount cache in slot buffers plus the socket-buffer fitter's share.
 * Whatever the knob says, the client never puts a frame above 1 MiB on the
 * wire until the server grants the capability: old servers keep receiving
 * exactly the legacy geometry. */
static uint dtfs_writeback_frame_bytes = DTFS_WB_FRAME_BYTES_DEFAULT;
module_param_named(writeback_frame_bytes, dtfs_writeback_frame_bytes, uint, 0644);
MODULE_PARM_DESC(writeback_frame_bytes, "writeback frame ceiling in bytes (1 MiB..4 MiB, default 1 MiB; 4 MiB requires CAPS grant WRITE_FRAME_4M)");
/* 2026-11-19 mark-delete: a local-first unlink's durable point is its journal
 * append; the server application drains asynchronously (batched by the
 * journal worker).  unlink_defer=0 restores STRICT mode (the unlink waits
 * for the record to be applied server-side).  unlink_defer_max_ms bounds
 * the deferral: once the oldest pending unlink is older than this, the next
 * unlink append performs a journal sync before returning.  Crash window (the
 * documented contract): a record whose append completed is replayed by the
 * journal worker after any reconnect; records appended to the VOLATILE
 * in-memory journal but never applied are lost with a client crash -- the
 * name resurrects, exactly like every other local-first namespace op. */
static uint dtfs_journal_batch_ms = 2;
module_param_named(journal_batch_ms, dtfs_journal_batch_ms, uint, 0644);
MODULE_PARM_DESC(journal_batch_ms, "append-side journal coalescing grace in ms (0 = drain immediately, default 2)");
static uint dtfs_unlink_defer = 1;
module_param_named(unlink_defer, dtfs_unlink_defer, uint, 0644);
MODULE_PARM_DESC(unlink_defer, "defer local-first unlinks to the journal drain (0 = wait for server apply)");
static uint dtfs_unlink_defer_max_ms = 3000;
module_param_named(unlink_defer_max_ms, dtfs_unlink_defer_max_ms, uint, 0644);
static uint dtfs_default_remote_data_port;
module_param_named(default_remote_data_port, dtfs_default_remote_data_port, uint, 0644);
MODULE_PARM_DESC(unlink_defer_max_ms, "max age of a pending journaled unlink before an append syncs (default 3000)");
/* Feature 1 (Bazel digest xattr): async SHA256 side-car attribute.  The
 * producer runs only for settled inodes under the byte cap; over-cap or
 * failed files get NO attribute (Bazel falls back to full hashing); the
 * value is never fabricated. */
static uint dtfs_digest_enabled = 1;
module_param_named(digest_xattr, dtfs_digest_enabled, uint, 0644);
MODULE_PARM_DESC(digest_xattr, "async SHA256 digest xattr producer (0 disables)");
static unsigned long long dtfs_digest_max_bytes = 2147483648ULL;
module_param_named(digest_xattr_max_bytes, dtfs_digest_max_bytes, ullong, 0644);
MODULE_PARM_DESC(digest_xattr_max_bytes, "GEN SHA256 UPPER SIZE: largest file that gets a digest (default 2 GiB)");
static char *dtfs_digest_name = "user.sha256";
module_param_named(digest_xattr_name, dtfs_digest_name, charp, 0644);
MODULE_PARM_DESC(digest_xattr_name, "digest xattr name (default user.sha256)");
static uint dtfs_digest_workers = 2;
module_param_named(digest_xattr_workers, dtfs_digest_workers, uint, 0644);
MODULE_PARM_DESC(digest_xattr_workers, "bounded digest workers for eager/lazy overflow (1..8, default 2)");
/* Lazy PRD revision: default ZERO background hashing.  Eager generation
 * exists only for ops use (digest_xattr_eager=1). */
static uint dtfs_digest_eager;
module_param_named(digest_xattr_eager, dtfs_digest_eager, uint, 0644);
MODULE_PARM_DESC(digest_xattr_eager, "background generation after writes (default 0 = lazy on demand only)");
static uint dtfs_digest_wait_ms = 2000;
module_param_named(digest_wait_ms, dtfs_digest_wait_ms, uint, 0644);
MODULE_PARM_DESC(digest_wait_ms, "bounded wait of one lazy getxattr computation (default 2000)");
/* Test-only knob for the D01-C5 race gate: widens the gap between the
 * digest's final re-validation and its preconditioned SETXATTR so a
 * concurrent content change can be injected deterministically. */
static uint dtfs_digest_store_delay_ms;
module_param_named(digest_store_delay_ms, dtfs_digest_store_delay_ms, uint, 0644);
MODULE_PARM_DESC(digest_store_delay_ms,
 "test-only delay between digest re-validation and SETXATTR (default 0)");
#define DTFS_DIGEST_DELAY_MS 250U
static struct workqueue_struct *dtfs_digest_wq;
/* Wait-first pressure: how long a budget-pressured syscall waits (with
 * progress wakeups) before the EBUSY backstop; inode charges are force-
 * charged instead.  Clamped to [1 s, 600 s]; 60-300 s recommended. */
static uint dtfs_pressure_wait_ms = DTFS_PRESSURE_WAIT_MS_DEFAULT;
module_param_named(pressure_wait_ms, dtfs_pressure_wait_ms, uint, 0644);
MODULE_PARM_DESC(pressure_wait_ms, "max interruptible wait for budget pressure before EBUSY/force (default 120000)");
/* D4 (ledger 2026-11-18): the umount/shutdown drain of DTFS dirty pages must
 * be bounded.  When the remaining dirty set cannot reach the server (dead or
 * wedged backend, pool deadlock), the old umount path declined to give up
 * (only signals aborted it), so systemd's shutdown transaction hung at
 * "Syncing filesystems" until the watchdog SIGKILLed a D-state task and the
 * machine stayed half-shut-down (25.25 2026-11-17 20:26).  Both umount-side
 * flush loops (kill_sb barrier and the flush_on_sync retry in ->sync_fs) now
 * abandon after this bound: an "UNLOAD UNSAFE" event is logged, the module
 * pins itself (rmmod EBUSY; reboot required) and the umount returns.  This
 * is fatal-by-design, like every UNSAFE path; data still dirty at that point
 * is lost.  Default 90000 keeps the previous 3xDTFS_TIMEOUT worst case. */
static uint dtfs_umount_drain_ms = 90000;
module_param_named(umount_drain_ms, dtfs_umount_drain_ms, uint, 0644);
MODULE_PARM_DESC(umount_drain_ms, "bounded umount/shutdown drain for dirty pages before UNSAFE give-up (1000..600000, default 90000)");
/* D3 (ledger 2026-11-18, M3-POOL family): the pool-deadlock incident left
 * the dirty set pinned at the pool cap (dirty 26,806 inodes, 20+ min with no
 * progress) because nothing holds new writes back while the writeback
 * stream works through the backlog -- foreground writes kept re-consuming
 * every byte eviction returned.  Buffered writes are now throttled while
 * the node-wide dirty bytes sit above the high watermark, resume at the low
 * watermark, and the throttle actively kicks the writeback shards.  It is
 * advisory: it never fails a write, stops on signals/teardown or after
 * dirty_throttle_max_ms, and O_DIRECT writes bypass it entirely (A1: direct
 * writes must return without waiting).  0 disables the throttle (the
 * watermark counters keep working). */
static uint dtfs_dirty_high_pct = 60;
module_param_named(dirty_high_pct, dtfs_dirty_high_pct, uint, 0644);
MODULE_PARM_DESC(dirty_high_pct, "dirty watermark in percent of node pool that throttles new buffered writes (0=off, default 60)");
static uint dtfs_dirty_low_pct = 30;
module_param_named(dirty_low_pct, dtfs_dirty_low_pct, uint, 0644);
MODULE_PARM_DESC(dirty_low_pct, "resume watermark as percent of the current high watermark (default 30)");
static uint dtfs_dirty_throttle_max_ms = 30000;
module_param_named(dirty_throttle_max_ms, dtfs_dirty_throttle_max_ms, uint, 0644);
MODULE_PARM_DESC(dirty_throttle_max_ms, "max total throttle wait per write before it proceeds anyway (default 30000)");
/* D3 continued (pool-drain design 2026-11-18): the pool-deadlock incident was
 * a fixed point -- dirty pages cannot be reclaimed (only written back), every
 * writeback attempt failed upstream and was re-dirtied, and the dirty worker
 * had no fairness, no progress bound and no fast path for new writes.  This
 * batch makes the watermarks adaptive (they follow the pool's real headroom
 * and the mount's own cache_bytes), adds a drain-rate-proportional ingress
 * quota for buffered writes, and gives the whole drain path a STALLED state
 * with bounded fallbacks (fast -EBUSY / -EAGAIN instead of 100 s-class waits).
 * O_DIRECT keeps its red line: no throttle, no quota, no budget sleep. */
static uint dtfs_drain_stall_ms = 60000;
module_param_named(drain_stall_ms, dtfs_drain_stall_ms, uint, 0644);
MODULE_PARM_DESC(drain_stall_ms, "zero-drain-progress window before STALLED bounded fallback (0=off, default 60000)");
static uint dtfs_drain_sync_fail_ms = 5000;
module_param_named(drain_sync_fail_ms, dtfs_drain_sync_fail_ms, uint, 0644);
MODULE_PARM_DESC(drain_sync_fail_ms, "STALLED fsync/syncfs give-up bound before a retryable -EBUSY (default 5000)");
static uint dtfs_wb_meta_gate_ms = 5000;
module_param_named(wb_meta_gate_ms, dtfs_wb_meta_gate_ms, uint, 0644);
MODULE_PARM_DESC(wb_meta_gate_ms, "writeback journal-gate/OPEN deadline before -EAGAIN (100..30000, 0=DTFS_TIMEOUT cap, default 5000)");
#define DTFS_JOURNAL_FAIL_FAST_DEFAULT 3U
static uint dtfs_journal_fail_fast = DTFS_JOURNAL_FAIL_FAST_DEFAULT;
module_param_named(journal_fail_fast, dtfs_journal_fail_fast, uint, 0644);
MODULE_PARM_DESC(journal_fail_fast, "consecutive journal transport failures before meta_gate fast-fail (1..32, default 3)");
/* Ingress quota: rate = dirty_ingress_bps when nonzero, else
 * max(dirty_ingress_floor_bps, dirty_ingress_gain x drain-rate EWMA).  Only
 * applies while the dirty set is at/above the low watermark; 0 floor with 0
 * gain disables the quota. */
static uint dtfs_dirty_ingress_gain = 2;
module_param_named(dirty_ingress_gain, dtfs_dirty_ingress_gain, uint, 0644);
MODULE_PARM_DESC(dirty_ingress_gain, "buffered-write ingress quota as multiple of the measured drain rate (default 2)");
static unsigned long long dtfs_dirty_ingress_floor_bps = 16ULL << 20;
module_param_named(dirty_ingress_floor_bps, dtfs_dirty_ingress_floor_bps, ullong, 0644);
MODULE_PARM_DESC(dirty_ingress_floor_bps, "minimum buffered-write ingress quota in bytes/s (default 16 MiB/s)");
static unsigned long long dtfs_dirty_ingress_bps;
module_param_named(dirty_ingress_bps, dtfs_dirty_ingress_bps, ullong, 0644);
MODULE_PARM_DESC(dirty_ingress_bps, "explicit buffered-write ingress quota in bytes/s (0=derive from drain rate)");
static uint dtfs_wb_rate_share_pct = 50;
module_param_named(wb_rate_share_pct, dtfs_wb_rate_share_pct, uint, 0644);
MODULE_PARM_DESC(wb_rate_share_pct, "writeback share of a finite write_bps rate (percent, default 50)");
static unsigned long long dtfs_pool_meta_floor_bytes;
module_param_named(pool_meta_floor_bytes, dtfs_pool_meta_floor_bytes, ullong, 0644);
MODULE_PARM_DESC(pool_meta_floor_bytes, "node pool bytes reserved for metadata admission (0=auto, default 0)");
static unsigned long long dtfs_direct_floor_bytes;
module_param_named(direct_floor_bytes, dtfs_direct_floor_bytes, ullong, 0644);
MODULE_PARM_DESC(direct_floor_bytes, "node pool bytes reserved for O_DIRECT page admission (0=auto, default 0)");
/* D2 (ledger 2026-11-18, T4): inode allocation has no errno channel, so the
 * old strategy force-charged past the budget and made every further inode
 * charge wait out the full pressure deadline -- a large `du` crawled at one
 * inode per 120 s and looked hung (S state, 24-25 min).  Inode charges now
 * wait at most this long and then FAIL (-EBUSY -> alloc_inode NULL ->
 * ENOMEM at the syscall, killable throughout); the first timeout latches a
 * short starvation window so later charges skip even that wait.  A larger
 * value trades burst tolerance for latency; 0 restores the old unbounded
 * force-charge behaviour. */
static uint dtfs_meta_admit_ms = 2000;
module_param_named(meta_admit_ms, dtfs_meta_admit_ms, uint, 0644);
MODULE_PARM_DESC(meta_admit_ms, "bounded inode-admission wait before -EBUSY (100..30000, 0=off, default 2000)");
/* W3 host-wide <=80% aggregate bandwidth cap across all DTFS mounts + background
 * writeback/readfill + local disk cache/staging.  Control-plane opcodes stay
 * exempt so heartbeats, claims and statfs never stall behind data saturation. */
static uint dtfs_host_max_bw_percent = 80;
module_param_named(host_max_bw_percent, dtfs_host_max_bw_percent, uint, 0644);
MODULE_PARM_DESC(host_max_bw_percent, "host aggregate bandwidth ceiling in percent of link/disk baseline (1..100, default 80)");
static uint dtfs_host_link_mbps;
module_param_named(host_link_mbps, dtfs_host_link_mbps, uint, 0644);
MODULE_PARM_DESC(host_link_mbps, "explicit host link baseline in Mbit/s (0=auto-detect via ethtool / vCPU tier)");
static uint dtfs_host_disk_mbps = 24000;
module_param_named(host_disk_mbps, dtfs_host_disk_mbps, uint, 0644);
MODULE_PARM_DESC(host_disk_mbps, "host aggregate local-disk IO baseline in Mbit/s (default 24000 = 3000 MB/s)");
/* D2: after an inode charge exhausts its meta deadline, later inode charges
 * fail at once while this latch holds, so a large traversal cannot crawl one
 * inode per deadline (T4).  Cleared by any inode charge that gets admitted
 * again. */
static unsigned long dtfs_meta_starve_until;
static const struct inode_operations dtfs_dir_iops, dtfs_file_iops, dtfs_link_iops;
/* Mount registry for the stats files: the show function looks the mount up by
 * the directory name under this mutex, and put_super unlinks before freeing
 * sbi, so no stats fd can ever dereference a freed mount. */
static LIST_HEAD(dtfs_mounts);
static DEFINE_MUTEX(dtfs_mounts_lock);
static const struct file_operations dtfs_file_fops, dtfs_dir_fops;
static const struct address_space_operations dtfs_aops;
static const struct super_operations dtfs_super_ops;
static const struct xattr_handler *dtfs_xattr_handlers[];
/* Defined with the writeback engine below; writable opens create the handle
 * eagerly so write(2) itself never initiates a network operation (A4). */
static int dtfs_ensure_wb(struct file *file);
static int dtfs_wb_ensure(struct inode *inode, u64 *fh_out);
static void dtfs_wb_release_idle_fh(struct inode *inode);
static void dtfs_dedup_invalidate_inode(struct inode *inode);
/* local-first metadata (defined in the journal block further down) */
static bool dtfs_journal_ok(struct dtfs_sb *sbi);
static struct dentry *dtfs_lookup_local(struct inode *dir, struct dentry *dentry);
static int dtfs_local_new(struct inode *dir, struct dentry *dentry,
                          umode_t mode, u32 kind, u32 rdev,
                          const char *target, u32 tlen);
static int dtfs_local_unlink(struct inode *dir, struct dentry *dentry, bool rmdir);
static int dtfs_local_rename(struct inode *old_dir, struct dentry *old,
                             struct inode *new_dir, struct dentry *new,
                             unsigned int flags);
static void dtfs_inode_free_local(struct dtfs_inode *di);
static int dtfs_journal_append(struct dtfs_sb *sbi, u32 type, const void *body,
                               u32 blen, u64 *seq_out);
static int dtfs_journal_append_mtime(struct dtfs_sb *sbi, struct inode *inode,
                                     u64 snap_gen, bool nowait,
                                     const void *body, u32 blen, u64 *seq_out);
static void dtfs_mtime_flush(struct inode *inode, bool nowait);
static inline bool dtfs_write_mtime_cap(struct dtfs_sb *sbi)
{
 if (!sbi)
  return false;
 if (sbi->has_data_channel)
  return READ_ONCE(sbi->data_caps_done) &&
         (READ_ONCE(sbi->data_caps) & DTFS_CAP_WRITE_MTIME);
 return sbi->caps_done && (sbi->caps_granted & DTFS_CAP_WRITE_MTIME);
}
static int dtfs_journal_sync(struct dtfs_sb *sbi);
static inline void dtfs_journal_mark_urgent(struct dtfs_sb *sbi, u64 seq)
{
 s64 cur = atomic64_read(&sbi->journal_urgent_seq);

 while ((s64)seq > cur &&
        atomic64_cmpxchg(&sbi->journal_urgent_seq, cur, (s64)seq) != cur)
  cur = atomic64_read(&sbi->journal_urgent_seq);
 if (sbi->journal_wq && READ_ONCE(sbi->journal_initialized) &&
     !READ_ONCE(sbi->stopping))
  mod_delayed_work(sbi->journal_wq, &sbi->journal_work, 0);
}
static inline void dtfs_journal_kick_for_inode(struct dtfs_sb *sbi,
                                               struct inode *inode)
{
 u64 cseq;

 if (!sbi->journal_initialized || !sbi->journal_wq || READ_ONCE(sbi->stopping))
  return;
 cseq = READ_ONCE(DTFS_I(inode)->create_seq);
 if (cseq && atomic64_read(&sbi->journal_applied) < (s64)cseq)
  dtfs_journal_mark_urgent(sbi, cseq);
}
static int dtfs_data_barrier(struct dtfs_sb *sbi, u64 ino, u32 barrier_flags,
                             u64 offset);
static int dtfs_data_pending_size(struct dtfs_sb *sbi, u64 ino,
                                  u64 *pending_size, u64 *pending_flags);
static bool dtfs_reconcile_live_pending_size(struct dtfs_sb *sbi,
                                             struct inode *inode,
                                             struct dtfs_stat *stat,
                                             u64 *remote_gen,
                                             bool want_gen,
                                             u64 *remote_blocks);
static int dtfs_reconcile_post_lookup_stat(struct super_block *sb,
                                           struct dtfs_stat *stat,
                                           bool allow_getattr,
                                           bool *has_local_pending_out);
static void dtfs_queue_discard(struct dtfs_sb *sbi, u64 ino);
static void dtfs_discard_work(struct work_struct *work);
static void dtfs_discard_queue_drain(struct dtfs_sb *sbi, bool send);
static inline void dtfs_journal_note_setattr(struct dtfs_sb *sbi, u64 seq)
{
 s64 cur = atomic64_read(&sbi->journal_setattr_seq);

 while ((s64)seq > cur &&
        atomic64_cmpxchg(&sbi->journal_setattr_seq, cur, (s64)seq) != cur)
  cur = atomic64_read(&sbi->journal_setattr_seq);
}
static int dtfs_meta_gate(struct inode *inode);
static int dtfs_meta_gate_until(struct inode *inode, unsigned long deadline);
static int dtfs_meta_gate_seq_until(struct dtfs_sb *sbi, u64 seq,
                                    unsigned long deadline);
static void dtfs_attr_sync_drain(struct dtfs_sb *sbi);
static void dtfs_journal_note_ok(struct dtfs_sb *sbi);
static int dtfs_journal_tripped_err(struct dtfs_sb *sbi);
static int dtfs_dir_ensure_snapshot(struct inode *dir);
static struct dtfs_dir_ent *dtfs_dir_find_locked(struct dtfs_inode *di,
                                                 const char *name, u32 len);
static struct dtfs_dir_ent *dtfs_dir_add_locked(struct dtfs_sb *sbi,
                                                struct dtfs_inode *di,
                                                const char *name, u32 len,
                                                u64 ino,
                                                const struct dtfs_stat *stat);
static void dtfs_dir_remove_locked(struct dtfs_inode *di, struct dtfs_dir_ent *ent);
static long dtfs_reclaim_clean(struct super_block *sb, bool force);
static void dtfs_attr_sync_reset(struct dtfs_sb *sbi);
static bool dtfs_wb_handle_error(int ret);
static void dtfs_rdp_schedule(struct dentry *parent);
static bool dtfs_local_dir_fastpath(struct dtfs_sb *sbi);
static void dtfs_register_live_fh(struct inode *inode, struct dtfs_file *df);
static void dtfs_open_coherence_check(struct inode *inode, struct file *file);
static int dtfs_page_try_reserve(struct page *page);
static int dtfs_charge_admit(struct dtfs_sb *sbi, u64 amount, bool inode_charge);
static void dtfs_umount_drain_giveup(struct dtfs_sb *sbi, const char *site,
                                     unsigned long started);
static void dtfs_dirty_kick(struct dtfs_sb *sbi, unsigned long delay);
static void dtfs_dirty_kick_all(struct dtfs_sb *sbi);
static void dtfs_digest_schedule(struct inode *inode);
static void dtfs_digest_local_drop(struct inode *inode);
static void dtfs_digest_work(struct work_struct *work);
static bool dtfs_cache_first(struct dtfs_sb *sbi);
static int dtfs_budget_wait(struct dtfs_sb *sbi, unsigned long deadline,
                            unsigned int *sleep_ms);
static void dtfs_read_plane_ok(struct dtfs_sb *sbi);
static bool dtfs_rcache_serve(struct dtfs_sb *sbi, struct dtfs_read_req *req);
static void dtfs_rcache_fill(struct dtfs_sb *sbi, struct dtfs_read_req *req);
static void dtfs_rcache_fill_data(struct dtfs_sb *sbi, u64 ino, u64 offset,
                                  u64 server_epoch, u64 wgen,
                                  const void *data);
static struct dtfs_rcache_entry *dtfs_rcache_find_locked(struct dtfs_pool *pool,
                                                        u64 ino, u64 offset);
/* Phase 4 node-level local-disk read cache (kernel/dtfs_cache_disk.h). */
static int dtfs_disk_store_start(struct dtfs_sb *sbi);
static void dtfs_disk_store_idle(void);
static void dtfs_disk_store_exit(void);
static bool dtfs_disk_serve(struct dtfs_sb *sbi, struct dtfs_read_req *req);
static void dtfs_disk_fill(struct dtfs_sb *sbi, struct dtfs_read_req *req);
static void dtfs_disk_fill_data(struct dtfs_sb *sbi, u64 ino, u64 offset,
                                u64 server_epoch, const void *data);
static void dtfs_disk_invalidate_block(u64 ino, u64 offset);
static void dtfs_disk_invalidate_ino(u64 ino);
/* H4 (static audit 2026-11-18): claim-grant identity for the node caches. */
static u64 dtfs_rcache_purge_epoch(struct dtfs_pool *pool, u64 epoch);
static u64 dtfs_disk_purge_epoch(u64 epoch);
static bool dtfs_epoch_invalidate_pages(struct dtfs_sb *sbi);
static void dtfs_disk_sweep_work(struct work_struct *work);
/* G11 W2 isolated-writeback dirty staging (implementation follows the
 * writeback engine).  The staging area holds acknowledged-but-unsent bytes
 * under <cache_disk>/dirty/<mount>/; it is volatile state, never a
 * persistence layer, and every remount discards it. */
static int dtfs_stage_serve(struct dtfs_sb *sbi, struct dtfs_read_req *req);
static bool dtfs_stage_inode_active(struct inode *inode);
static void dtfs_stage_cancel_page(struct inode *inode, pgoff_t index);
static void dtfs_stage_cancel_range(struct inode *inode, loff_t start,
                                    loff_t end);
static bool dtfs_stage_order_blocked(struct inode *inode);
static int dtfs_stage_sync_inode(struct inode *inode, loff_t start, loff_t end,
                                 unsigned long wait_ms);
static int dtfs_stage_drain_all(struct dtfs_sb *sbi);
static int dtfs_stage_start(struct dtfs_sb *sbi);
static void dtfs_stage_stop(struct dtfs_sb *sbi);
static void dtfs_stage_purge_all(struct dtfs_sb *sbi);
static void dtfs_stage_barrier_begin(struct dtfs_sb *sbi);
static void dtfs_stage_barrier_end(struct dtfs_sb *sbi);
static void dtfs_stage_kick(struct dtfs_sb *sbi, unsigned long delay);
static void dtfs_stage_wake(struct dtfs_sb *sbi);
static bool dtfs_stage_enabled(struct dtfs_sb *sbi);
static bool dtfs_stage_demote_armed(struct dtfs_sb *sbi);
static bool dtfs_stage_stall_demote(struct dtfs_sb *sbi);
static bool dtfs_stage_persist_stall(struct dtfs_sb *sbi);
static bool dtfs_stage_inode_has_entries(struct inode *inode);
static bool dtfs_inode_unreachable(struct inode *inode);
static ssize_t dtfs_xattr_read_view(struct inode *inode, const char *name,
                                    void *buffer, size_t size);
static ssize_t dtfs_xattr_fetch(struct inode *inode, unsigned int opcode,
                                const char *name, void *buffer, size_t size);
static bool dtfs_xattr_digest_server_direct(struct dtfs_sb *sbi,
                                            const char *name);
/* D01-C5: digest content-version handshake (server granted
 * DTFS_CAP_DIGEST_VER).  dtfs_digest_ver_ok() gates the versioned
 * GETATTR/SETXATTR frames; the snapshot helper refreshes the inode's
 * server view and captures the generation the hash must claim. */
static bool dtfs_digest_ver_ok(struct dtfs_sb *sbi);
static int dtfs_digest_srv_snapshot(struct inode *inode, u64 *sgen);
/* B01 sparse-hole: written-extent map (see struct dtfs_inode). */
static int dtfs_ext_mark(struct inode *inode, loff_t off, loff_t len);
static bool dtfs_inode_alloc_blocks(struct inode *inode, u64 *blocks);
static void dtfs_ext_blocks_sync(struct inode *inode);
static void dtfs_ext_clear(struct inode *inode, loff_t off, loff_t len);
static void dtfs_ext_reset(struct inode *inode, bool authoritative);
static void dtfs_ext_destroy(struct inode *inode);
static void dtfs_ext_shrink(struct inode *inode, loff_t newsize);
static void dtfs_ext_move(struct inode *inode, loff_t src, loff_t dst,
                          loff_t len);
static loff_t dtfs_ext_first_data(struct inode *inode, loff_t off, loff_t end);
/* A03 append-duplication fix: OPEN/CREATE_OPEN flags for the server. */
static u32 dtfs_server_open_flags(unsigned int flags);
static loff_t dtfs_ext_first_hole(struct inode *inode, loff_t off, loff_t end);
static void dtfs_digest_local_drop(struct inode *inode);
static void dtfs_dedup_invalidate_inode(struct inode *inode);
/* v0.3 hardening, hard limits, GCRA QoS, quotas, prefix ACL, memory trimmer,
 * sysfs/procfs/ioctl, and zero-copy local transport forward declarations. */
static u64 dtfs_alloc_write_gen_base(struct dtfs_sb *sbi);
static void dtfs_bump_write_gen(struct inode *inode);
static int dtfs_hard_dirty_admit(struct dtfs_sb *sbi, u64 add_bytes);
static int dtfs_inflight_acquire(struct dtfs_sb *sbi, u64 bytes,
                                 unsigned long deadline);
static void dtfs_inflight_release(struct dtfs_sb *sbi, u64 bytes);
static void dtfs_gcra_reinit(struct dtfs_sb *sbi);
static int dtfs_qos_pace_io(struct dtfs_sb *sbi, bool write, u64 bytes,
                            unsigned long deadline);
static int dtfs_qos_pace_meta(struct dtfs_sb *sbi, unsigned long deadline);
static void dtfs_qos_sync_from_server(struct dtfs_sb *sbi);
static int dtfs_quota_check_bytes(struct dtfs_sb *sbi, u64 add_bytes);
static int dtfs_quota_check_inodes(struct dtfs_sb *sbi, u64 add_inodes);
static int dtfs_open_files_acquire(struct dtfs_sb *sbi);
static void dtfs_open_files_release(struct dtfs_sb *sbi);
static int dtfs_acl_replace_table(struct dtfs_sb *sbi, u32 mode, u32 def_eff,
                                  const struct dtfs_acl_rule_pod *rules,
                                  u32 count);
static int dtfs_acl_check_dentry(struct dtfs_sb *sbi, struct dentry *dentry,
                                 u32 perm);
static void dtfs_acl_sync_from_server(struct dtfs_sb *sbi);
static void dtfs_clean_lru_touch(struct inode *inode);
static void dtfs_clean_lru_del(struct inode *inode);
static unsigned int dtfs_meta_trim_targeted(struct dtfs_sb *sbi,
                                            unsigned int max_prune,
                                            bool ignore_grace);
static void dtfs_meta_trim_work_fn(struct work_struct *work);
static void dtfs_local_coh_work_fn(struct work_struct *work);
static int dtfs_local_connect_init(struct dtfs_sb *sbi);
static void dtfs_local_teardown(struct dtfs_sb *sbi);
static void dtfs_disk_fill_data_len(struct dtfs_sb *sbi, u64 ino, u64 offset,
                                    u64 server_epoch, const void *data, u32 len);
static int dtfs_sysfs_mount_register(struct dtfs_sb *sbi);
static void dtfs_sysfs_mount_unregister(struct dtfs_sb *sbi);
static long dtfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg);
static ssize_t dtfs_copy_file_range(struct file *file_in, loff_t pos_in,
                                    struct file *file_out, loff_t pos_out,
                                    size_t len, unsigned int flags);
static int dtfs_flock(struct file *filp, int cmd, struct file_lock *fl);
static int dtfs_lock(struct file *filp, int cmd, struct file_lock *fl);
static const struct proc_ops dtfs_limits_proc_ops;
static const struct proc_ops dtfs_acl_proc_ops;

static void dtfs_pool_init(void)
{
 unsigned int i;
 mutex_init(&dtfs_pool.lock);
 mutex_init(&dtfs_pool.dedup_lock);
 mutex_init(&dtfs_pool.rcache_lock);
 INIT_LIST_HEAD(&dtfs_pool.mounts);
 init_waitqueue_head(&dtfs_pool.budget_wait);
 atomic64_set(&dtfs_pool.budget_wake_seq, 0);
 INIT_LIST_HEAD(&dtfs_pool.dedup_lru);
 INIT_LIST_HEAD(&dtfs_pool.prov_lru);
 INIT_LIST_HEAD(&dtfs_pool.rcache_lru);
 for (i = 0; i < DTFS_DEDUP_BUCKETS; i++)
  INIT_LIST_HEAD(&dtfs_pool.dedup_buckets[i]);
 for (i = 0; i < DTFS_PROV_BUCKETS; i++) {
  INIT_HLIST_HEAD(&dtfs_pool.prov_buckets[i]);
  INIT_HLIST_HEAD(&dtfs_pool.prov_ino_buckets[i]);
  INIT_HLIST_HEAD(&dtfs_pool.rcache_buckets[i]);
  INIT_HLIST_HEAD(&dtfs_pool.disk.buckets[i]);
  INIT_HLIST_HEAD(&dtfs_pool.disk.ino_buckets[i]);
 }
 atomic_set(&dtfs_pool.active_writers, 0);
 atomic64_set(&dtfs_pool.prov_scan_entries, 0);
 atomic64_set(&dtfs_pool.rcache_scan_entries, 0);
 memset(&dtfs_pool.host_bw, 0, sizeof(dtfs_pool.host_bw));
 mutex_init(&dtfs_pool.disk.lock);
 INIT_LIST_HEAD(&dtfs_pool.disk.lru);
 INIT_WORK(&dtfs_pool.disk.sweep_work, dtfs_disk_sweep_work);
 atomic_set(&dtfs_pool.disk.queued, 0);
 atomic_set(&dtfs_pool.disk.active, 0);
 dtfs_pool.disk.sweep_scheduled = false;
 dtfs_pool.disk.meta_used = 0;
 do {
  dtfs_pool.disk.pool_id = get_random_u64();
 } while (!dtfs_pool.disk.pool_id);
 if (dtfs_pool_bytes)
  dtfs_pool.cap = dtfs_pool_bytes;
 else
  dtfs_pool.cap = (u64)totalram_pages() * PAGE_SIZE / 100 *
                  clamp_t(unsigned int, dtfs_pool_percent, 1U, 90U);
 dtfs_pool.disk.meta_cap = max_t(u64, dtfs_pool.cap / 16, 4ULL << 20);
 atomic64_set(&dtfs_pool.used, 0);
 atomic64_set(&dtfs_pool.peak, 0);
 /* D3 pool-drain state: one node-wide signal shared by every mount. */
 atomic_set(&dtfs_pool.drain_state, DTFS_DRAIN_HEALTHY);
 atomic64_set(&dtfs_pool.drain_rate_bps, 0);
 atomic64_set(&dtfs_pool.drain_last_progress, jiffies);
 atomic64_set(&dtfs_pool.drain_last_ack_jiffies, jiffies);
 atomic64_set(&dtfs_pool.wb_inflight_epoch_jiffies, jiffies);
}
static u64 dtfs_pool_available(void)
{
 u64 cap = READ_ONCE(dtfs_pool.cap);
 s64 used = atomic64_read(&dtfs_pool.used);
 if (used < 0)
  return cap;
 return used >= (s64)cap ? 0 : cap - (u64)used;
}

/* D3: watermarks and accounting helpers.  The watermarks are adaptive: the
 * static percentage applies to min(node pool, this mount's cache_bytes), and
 * the result is further clamped by the pool's real headroom -- dirty may only
 * grow into what is left after the metadata floor (D + A - F).  Admission
 * compares Dp = D - I (dirty minus writeback in flight), so pages already
 * draining do not re-trigger the throttle. */
static u64 dtfs_pool_meta_floor(void)
{
 u64 cap = READ_ONCE(dtfs_pool.cap);
 u64 floor;

 if (READ_ONCE(dtfs_pool_meta_floor_bytes))
  floor = READ_ONCE(dtfs_pool_meta_floor_bytes);
 else
  floor = min_t(u64, cap / 8, max_t(u64, 4ULL << 20, cap / 50));

 return min_t(u64, floor, cap / 2);
}

static u64 dtfs_direct_floor(void)
{
 u64 cap = READ_ONCE(dtfs_pool.cap);
 u64 floor;

 if (READ_ONCE(dtfs_direct_floor_bytes))
  floor = READ_ONCE(dtfs_direct_floor_bytes);
 else
  floor = min_t(u64, cap / 64, 64ULL << 20);

 return min_t(u64, floor, cap / 2);
}

static u64 dtfs_dirty_min_gap(void)
{
 u64 cap = READ_ONCE(dtfs_pool.cap);

 return max_t(u64, 2ULL << 20, cap / 100);
}

static u64 dtfs_vcpu_fallback_mbps(void)
{
 unsigned int cpus = num_online_cpus();

 if (cpus >= 32U)
  return 25000ULL;
 if (cpus >= 16U)
  return 15000ULL;
 return 10000ULL;
}

static u64 dtfs_detect_link_mbps(bool may_lock_rtnl)
{
 s64 cached = atomic64_read(&dtfs_pool.host_bw.detected_mbps);
 s64 last = atomic64_read(&dtfs_pool.host_bw.sample_jiffies);
 struct net_device *dev;
 u32 best = 0;

 if (cached > 0 && last && time_before(jiffies, (unsigned long)last + 30 * HZ))
  return (u64)cached;
 /* Never take rtnl_lock / rtnl_trylock on hot data paths; background
  * dtfs_pool_watch_work and module init refresh the cached link speed. */
 if (!may_lock_rtnl)
  return cached > 0 ? (u64)cached : dtfs_vcpu_fallback_mbps();
 rtnl_lock();
 for_each_netdev(&init_net, dev) {
  struct ethtool_link_ksettings ks;

  if ((dev->flags & IFF_LOOPBACK) || !(dev->flags & IFF_UP))
   continue;
  memset(&ks, 0, sizeof(ks));
  if (!__ethtool_get_link_ksettings(dev, &ks) &&
      ks.base.speed > 0 && ks.base.speed < 1000000U &&
      ks.base.speed > best)
   best = ks.base.speed;
 }
 rtnl_unlock();
 if (!best)
  best = (u32)(cached > 0 ? cached : dtfs_vcpu_fallback_mbps());
 atomic64_set(&dtfs_pool.host_bw.detected_mbps, (s64)best);
 atomic64_set(&dtfs_pool.host_bw.sample_jiffies, (s64)jiffies);
 return best;
}

static u64 dtfs_host_bw_effective_bps(bool is_disk, bool is_loopback)
{
 u64 pct = clamp_t(uint, READ_ONCE(dtfs_host_max_bw_percent), 1U, 100U);
 u64 mbps;

 if (is_disk) {
  mbps = READ_ONCE(dtfs_host_disk_mbps);
  if (!mbps)
   mbps = 24000ULL;
 } else {
  mbps = READ_ONCE(dtfs_host_link_mbps);
  if (!mbps) {
   /* Loopback traffic stays inside host RAM unless an explicit host_link_mbps
    * ceiling was configured; cap loopback at pct% of the 50 Gbit/s RAM bus. */
   mbps = is_loopback ? 50000ULL : dtfs_detect_link_mbps(false);
  }
 }
 return div64_u64(mbps * 1000000ULL * pct, 100ULL);
}

static inline bool dtfs_bw_exempt_op(unsigned int op)
{
 /* Control-plane, health & barrier opcodes (AUTH=1, STATFS=19, HEARTBEAT=27,
  * ENDMOUNT=28, CLAIM=33, CAPS=34, DATA_BARRIER=46) never stall behind
  * data-plane pacing. */
 return op == 1U || op == 19U || op == 27U || op == 28U || op == 33U ||
        op == 34U || op == DTFS_DATA_BARRIER;
}

static void dtfs_host_bw_pace(atomic64_t *tat_slot, atomic64_t *byte_cnt,
                              size_t bytes, bool is_disk, bool is_loopback,
                              unsigned long deadline)
{
 u64 rate_bps, dur_ns, burst_ns, now, tat, wait_ns, slept_ns = 0;
 s64 raw;

 if (!bytes)
  return;
 atomic64_add((s64)bytes, byte_cnt);
 rate_bps = dtfs_host_bw_effective_bps(is_disk, is_loopback);
 if (!rate_bps)
  return;
 dur_ns = div64_u64((u64)bytes * 8ULL * NSEC_PER_SEC, rate_bps);
 if (!dur_ns)
  dur_ns = 1ULL;
 /* 25 ms burst ceiling (capped at 16 MiB wire equivalent) keeps 1s/60s average
  * strictly inside the configured host_max_bw_percent budget. */
 burst_ns = min_t(u64, 25ULL * NSEC_PER_MSEC,
                  max_t(u64, dur_ns, 4ULL * NSEC_PER_MSEC));
 for (;;) {
  now = ktime_get_ns();
  raw = atomic64_read(tat_slot);
  tat = raw < (s64)now ? now : (u64)raw;
  if (tat - now <= burst_ns) {
   if (atomic64_cmpxchg(tat_slot, raw, (s64)(tat + dur_ns)) == raw)
    break;
   continue;
  }
  if (fatal_signal_pending(current))
   break;
  if (deadline && time_after_eq(jiffies, deadline))
   break;
  wait_ns = min_t(u64, tat - burst_ns - now, 10ULL * NSEC_PER_MSEC);
  if (!slept_ns)
   atomic64_inc(&dtfs_pool.host_bw.throttle_waits);
  usleep_range(max_t(unsigned long, 50UL, (unsigned long)(wait_ns / 1000ULL)),
               max_t(unsigned long, 100UL, (unsigned long)(wait_ns / 1000ULL) + 100UL));
  slept_ns += wait_ns;
 }
 if (slept_ns)
  atomic64_add((s64)slept_ns, &dtfs_pool.host_bw.throttle_ns);
}

static inline u64 dtfs_pool_surplus_slot_cost(const struct dtfs_sb *sbi,
                                              const struct dtfs_slot_pool *pool)
{
 u32 frame = (pool && pool->buf_bytes) ? pool->buf_bytes : sbi->wb_frame_bytes;

 return (u64)frame + 2ULL * sbi->sock_buf_bytes + DTFS_SOCK_OVERHEAD;
}

static inline unsigned int dtfs_max_budget_slots(const struct dtfs_sb *sbi,
                                                 const struct dtfs_slot_pool *pool)
{
 unsigned int floor = max_t(unsigned int, READ_ONCE(pool->min_slots), 1U);
 u64 cost = dtfs_pool_surplus_slot_cost(sbi, pool);
 u64 budget_cap = sbi->page_cache_bytes ? sbi->page_cache_bytes : sbi->cache_bytes;
 u64 surplus_budget;
 unsigned int extra;

 if (!cost || !budget_cap)
  return pool->slots_count;
 surplus_budget = (budget_cap * 3ULL) >> 3;
 if (surplus_budget < cost && (budget_cap >> 1) >= cost)
  surplus_budget = cost;
 extra = (unsigned int)min_t(u64, div64_u64(surplus_budget, cost),
                             (u64)pool->slots_count);
 return min_t(unsigned int, pool->slots_count,
              max_t(unsigned int, floor, floor + extra));
}

/* Reserve headroom inside the dirty-page cap for on-demand surplus connection
 * scaling (up to dtfs_max_budget_slots).  Clean read cache may still fill 100%
 * of page_cache_bytes because dtfs_reclaim_clean() frees it on demand, but
 * dirty pages must never starve dtfs_reserve() when writeback needs more slots. */
static inline u64 dtfs_surplus_slot_reserve(struct dtfs_sb *sbi)
{
 const struct dtfs_slot_pool *pool = dtfs_data_pool(sbi);
 unsigned int floor = max_t(unsigned int, READ_ONCE(pool->min_slots), 1U);
 unsigned int max_slots = dtfs_max_budget_slots(sbi, pool);

 if (!READ_ONCE(dtfs_param_slot_scale_enable) || max_slots <= floor)
  return 0;
 return (u64)(max_slots - floor) * dtfs_pool_surplus_slot_cost(sbi, pool);
}

static u64 dtfs_fair_dirty_cap(struct dtfs_sb *sbi)
{
 u64 pool_cap = READ_ONCE(dtfs_pool.cap);
 u64 page_cap = sbi->page_cache_bytes ? sbi->page_cache_bytes : sbi->cache_bytes;
 u64 slot_res = dtfs_surplus_slot_reserve(sbi);
 u64 dirty_cap = page_cap > slot_res ? page_cap - slot_res : (page_cap >> 1);
 int active = max(1, atomic_read(&dtfs_pool.active_writers));
 u64 pool_share = div64_u64(pool_cap * 80ULL / 100ULL, (u64)active);
 u64 min_reserve = min_t(u64, dirty_cap, 16ULL << 20);

 return min_t(u64, dirty_cap, max_t(u64, min_reserve, pool_share));
}

static u64 dtfs_dirty_high_bytes(struct dtfs_sb *sbi)
{
 u64 cap = READ_ONCE(dtfs_pool.cap);
 u64 eff = min(cap, dtfs_fair_dirty_cap(sbi));
 u64 gap = dtfs_dirty_min_gap();
 u64 pct = min_t(uint, READ_ONCE(dtfs_dirty_high_pct), 95U);
 u64 stat_high = eff / 100 * pct;
 s64 mdirty = sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0;
 s64 dyn;

 if (mdirty < 0)
  mdirty = 0;
 dyn = mdirty + (s64)dtfs_pool_available() - (s64)dtfs_pool_meta_floor();
 if (dyn < (s64)gap)
  dyn = (s64)gap;
 if (dyn > (s64)eff)
  dyn = (s64)eff;
 return max_t(u64, min(stat_high, (u64)dyn), gap);
}

static u64 dtfs_dirty_low_bytes(struct dtfs_sb *sbi)
{
 u64 high = dtfs_dirty_high_bytes(sbi);
 u64 gap = dtfs_dirty_min_gap();
 u64 low = high * min_t(uint, READ_ONCE(dtfs_dirty_low_pct), 95U) / 100;

 /* high >= gap by construction, so this cannot underflow. */
 if (low >= high)
  low = high > gap ? high - gap : high / 2;
 else if (high > gap && low > high - gap)
  low = high - gap;
 return max_t(u64, low, min_t(u64, gap, high));
}

/* Hard cap: the dirty set (all of it, including writeback in flight) may
 * never cover the metadata floor.  Touching it forces admission fast-fail
 * even when the soft high-watermark arithmetic would not (e.g. O_DIRECT
 * writes pushing dirty past the throttle band). */
static u64 dtfs_dirty_hard_bytes(struct dtfs_sb *sbi)
{
 u64 cap = READ_ONCE(dtfs_pool.cap);
 u64 page_cap = sbi->page_cache_bytes ? sbi->page_cache_bytes : sbi->cache_bytes;
 u64 slot_res = dtfs_surplus_slot_reserve(sbi);
 u64 eff = min(cap, page_cap > slot_res ? page_cap - slot_res : (page_cap >> 1));
 u64 floor = dtfs_pool_meta_floor();
 u64 hard = cap > floor ? cap - floor : cap;

 return min(eff, hard);
}

static u64 dtfs_dirty_pending_bytes(void)
{
 s64 dirty = atomic64_read(&dtfs_pool.dirty_bytes);
 s64 inflight = atomic64_read(&dtfs_pool.wb_inflight_bytes);

 if (dirty < 0)
  dirty = 0;
 if (inflight < 0)
  inflight = 0;
 return dirty > inflight ? (u64)(dirty - inflight) : 0;
}

static u64 dtfs_mount_dirty_pending_bytes(struct dtfs_sb *sbi)
{
 s64 dirty = sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0;
 s64 inflight = sbi->budget ? atomic64_read(&sbi->budget->wb_inflight_bytes) : 0;

 if (dirty < 0)
  dirty = 0;
 if (inflight < 0)
  inflight = 0;
 return dirty > inflight ? (u64)(dirty - inflight) : 0;
}

static bool dtfs_drain_stalled(struct dtfs_sb *sbi)
{
 return sbi && atomic_read(&sbi->drain_state) == DTFS_DRAIN_STALLED;
}

static void dtfs_atomic64_clamp_sub(atomic64_t *counter, u64 bytes, bool note_clamp)
{
 s64 old, next;

 for (;;) {
  old = atomic64_read(counter);
  next = old - (s64)bytes;
  if (next < 0) {
   next = 0;
   if (note_clamp)
    atomic64_inc(&dtfs_pool.dirty_account_clamp);
  }
  if (atomic64_cmpxchg(counter, old, next) == old)
   break;
 }
}

static void dtfs_budget_dirty_sub(struct dtfs_budget *budget, u64 bytes)
{
 if (budget)
  dtfs_atomic64_clamp_sub(&budget->dirty_bytes, bytes, false);
 dtfs_atomic64_clamp_sub(&dtfs_pool.dirty_bytes, bytes, true);
 atomic64_inc(&dtfs_pool.budget_wake_seq);
 if (wq_has_sleeper(&dtfs_pool.budget_wait))
  wake_up_all(&dtfs_pool.budget_wait);
}

static void dtfs_redirty_page(struct page *page)
{
 struct dtfs_inode *di = DTFS_I(page->mapping->host);
 struct dtfs_budget *budget = DTFS_SB(page->mapping->host->i_sb)->budget;

 atomic_inc(&di->stage_no_cancel);
 if (set_page_dirty(page))
  dtfs_budget_dirty_sub(budget, PAGE_SIZE);
 atomic_dec(&di->stage_no_cancel);
}

/* Ingress quota rate (bytes/s): explicit value wins, else the measured
 * drain rate scaled by dirty_ingress_gain, floored at
 * dirty_ingress_floor_bps.  0 gain with 0 floor disables the quota. */
static u64 dtfs_dirty_ingress_rate(void)
{
 u64 rate = READ_ONCE(dtfs_dirty_ingress_bps);
 u64 gain = READ_ONCE(dtfs_dirty_ingress_gain);
 u64 floor = READ_ONCE(dtfs_dirty_ingress_floor_bps);

 if (rate)
  return rate;
 if (!gain)
  return floor;
 rate = gain * atomic64_read(&dtfs_pool.drain_rate_bps);
 return max(rate, floor);
}

/* GCRA admission for one page of buffered write.  Returns 0 when the page's
 * quota was consumed, else the delay (ns) the caller should wait before
 * retrying -- the caller's 25 ms slices bound the total wait. */
static u64 dtfs_dirty_ingress_acquire(u64 bytes)
{
 u64 rate = dtfs_dirty_ingress_rate();
 u64 now, tat, duration, burst_ns, delay;
 s64 raw;

 if (!rate)
  return 0;
 /* rate is in bytes/s (dtfs_dirty_ingress_rate): never multiply by 8. */
 duration = div64_u64(bytes * NSEC_PER_SEC, rate);
 if (!duration)
  duration = 1;
 burst_ns = max_t(u64, 50ULL * NSEC_PER_USEC,
                  div64_u64((u64)PAGE_SIZE * NSEC_PER_SEC, rate));
 for (;;) {
  now = ktime_get_ns();
  raw = atomic64_read(&dtfs_pool.dirty_tat_ns);
  tat = raw < (s64)now ? now : (u64)raw;
  if (tat - now > burst_ns) {
   delay = tat - burst_ns - now;
   return min_t(u64, delay, NSEC_PER_SEC);
  }
  if (atomic64_cmpxchg(&dtfs_pool.dirty_tat_ns, raw,
                       (s64)(tat + duration)) == raw)
   return 0;
 }
}

/* D3 continued: buffered-write admission.  Above the high watermark a write
 * waits (25 ms slices, kicking the writeback shards) for the dirty set to
 * fall back to the low watermark; between low and high only the ingress
 * quota applies.  Advisory: bounded by dirty_throttle_max_ms and aborted by
 * signals/teardown.  Returns -EBUSY only for the bounded fallback: drain
 * STALLED and the dirty set at the hard cap -- fail fast instead of sleeping
 * out the page-budget deadline.  O_DIRECT callers must never come here. */
static int dtfs_dirty_admit(struct dtfs_sb *sbi)
{
 unsigned long start = jiffies;
 unsigned long max_ms = min_t(uint, READ_ONCE(dtfs_dirty_throttle_max_ms),
                              300000U);
 ktime_t wb0 = 0;
 bool throttled = false;
 /* G11 W4 (B01 seq write): on a cache-first mount (A02 fsync=memory) write(2)
  * returns locally and only cache-budget pressure may wait for the server --
  * the size of the mount's own page cache is the natural burst bound.  The
  * drain-rate ingress quota is a smoothing valve for durable mounts whose
  * un-acked backlog is bounded by the server's dirty-age line; applying it
  * to cache-first bursts throttled 64 MiB sequential writes to ~2x a stale
  * (EWMA) drain estimate while the data still fit comfortably below the high
  * watermark.  Skip just that quota below the watermark; the high/hard
  * watermark waits (real budget pressure) are unchanged. */
 bool cache_first = dtfs_cache_first(sbi);

 if (!READ_ONCE(dtfs_dirty_high_pct) || !max_ms)
  return 0;
 for (;;) {
  s64 dirty_raw = sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0;
  s64 pool_dirty_raw = atomic64_read(&dtfs_pool.dirty_bytes);
  u64 dirty = dirty_raw > 0 ? (u64)dirty_raw : 0;
  u64 pool_dirty = pool_dirty_raw > 0 ? (u64)pool_dirty_raw : 0;
  u64 dp = dtfs_mount_dirty_pending_bytes(sbi);
  u64 high = dtfs_dirty_high_bytes(sbi);
  u64 low = dtfs_dirty_low_bytes(sbi);
  u64 hard = dtfs_dirty_hard_bytes(sbi);
  u64 pool_hard = READ_ONCE(dtfs_pool.cap) > dtfs_pool_meta_floor() ?
                  READ_ONCE(dtfs_pool.cap) - dtfs_pool_meta_floor() :
                  READ_ONCE(dtfs_pool.cap);
  u64 delay_ns = 0;
  unsigned long slice_ms = 25;

  if (dtfs_drain_stalled(sbi) || dtfs_stage_persist_stall(sbi)) {
   if (dirty >= hard || pool_dirty >= pool_hard) {
    /* Bounded fallback: a stalled drain (or a parked staging persist lane)
     * plus a dirty set covering the metadata floor cannot admit one more
     * buffered page.  Fail fast. */
    if (dtfs_drain_stalled(sbi))
     atomic64_inc(&dtfs_pool.admit_fast_busy);
    else
     atomic64_inc(&sbi->ev_write_stall_busy);
    return -EBUSY;
   }
   /* Stalled but headroom exists: do not sit out the watermark wait --
    * the page-budget path owns the give-up decision from here. */
   break;
  }
  if (dp < low && dirty < hard && pool_dirty < pool_hard) {
   /* Out of the band: no watermark wait, no quota. */
   if (atomic_read(&sbi->drain_state) == DTFS_DRAIN_THROTTLED)
    atomic_set(&sbi->drain_state, DTFS_DRAIN_HEALTHY);
   if (atomic_read(&dtfs_pool.drain_state) == DTFS_DRAIN_THROTTLED)
    atomic_set(&dtfs_pool.drain_state, DTFS_DRAIN_HEALTHY);
   break;
  }
  if (cache_first && dp < high && dirty < hard && pool_dirty < pool_hard) {
   /* Cache-first contract: the high watermark is the only local-return
    * bound; admit the page without the drain-rate quota. */
   atomic64_inc(&sbi->ev_dirty_quota_bypass);
   break;
  }
  if (!throttled) {
   wb0 = ktime_get();
   throttled = true;
   atomic64_inc(&sbi->ev_dirty_throttle);
   if (atomic_read(&sbi->drain_state) == DTFS_DRAIN_HEALTHY)
    atomic_set(&sbi->drain_state, DTFS_DRAIN_THROTTLED);
   if (atomic_read(&dtfs_pool.drain_state) == DTFS_DRAIN_HEALTHY)
    atomic_set(&dtfs_pool.drain_state, DTFS_DRAIN_THROTTLED);
  }
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
   break;
  if (signal_pending(current))
   break;
  if (jiffies_to_msecs(jiffies - start) >= max_ms)
   break;
  if (dp < high && dirty < hard && pool_dirty < pool_hard) {
   /* Inside the band: only the drain-rate-proportional quota gates the
    * page.  A successful acquire admits this page. */
   delay_ns = dtfs_dirty_ingress_acquire(PAGE_SIZE);
   if (!delay_ns)
    break;
   atomic64_inc(&dtfs_pool.dirty_ingress_waits);
   slice_ms = max_t(u64, 1, min_t(u64, delay_ns / NSEC_PER_MSEC, 25));
  } else {
   /* Above the high watermark: hold the page back and make the drain the
    * only consumer of returned budget. */
   dtfs_dirty_kick_all(sbi);
  }
  if (jiffies_to_msecs(jiffies - start) + slice_ms > max_ms)
   slice_ms = max_ms - jiffies_to_msecs(jiffies - start);
  if (!slice_ms)
   break;
  atomic64_add(slice_ms, &dtfs_pool.dirty_ingress_wait_ms);
  wait_event_interruptible_timeout(
   dtfs_pool.budget_wait,
   READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting) ||
   (cache_first ? dtfs_mount_dirty_pending_bytes(sbi) < high :
                  dtfs_mount_dirty_pending_bytes(sbi) < low),
   msecs_to_jiffies(min_t(unsigned long, slice_ms, 5UL)));
 }
 if (throttled) {
  atomic64_add(jiffies_to_msecs(jiffies - start), &sbi->ev_dirty_throttle_ms);
  atomic64_add(ktime_to_ns(ktime_sub(ktime_get(), wb0)),
               &sbi->ev_write_admit_ns);
 }
 return 0;
}

/* ---------------- v0.3 write_gen wraparound, hard limits, QoS, quotas, ACL ---------------- */
static u64 dtfs_alloc_write_gen_base(struct dtfs_sb *sbi)
{
 s64 raw = atomic64_add_return((s64)DTFS_WRITE_GEN_STRIDE, &dtfs_write_gen_seq);
 u64 base = (u64)raw;

 if (base < DTFS_WRITE_GEN_STRIDE) {
  /* 64-bit wraparound after ~1.09T incarnations: skip 0, invalidate node read
   * caches so pre-wrap entries can never alias post-wrap generations. */
  if (base == 0) {
   raw = atomic64_add_return((s64)DTFS_WRITE_GEN_STRIDE, &dtfs_write_gen_seq);
   base = (u64)raw;
  }
  if (sbi) {
   atomic64_inc(&sbi->ev_write_gen_wraps);
   atomic64_inc(&sbi->dedup_epoch);
  }
  (void)dtfs_rcache_purge_epoch(&dtfs_pool, U64_MAX);
  (void)dtfs_disk_purge_epoch(U64_MAX);
 }
 return base;
}

static void dtfs_bump_write_gen(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 next = (u64)atomic64_inc_return(&di->write_gen);
 u64 base = READ_ONCE(di->write_gen_base);

 if ((u64)(next - base) >= DTFS_WRITE_GEN_STRIDE) {
  u64 fresh = dtfs_alloc_write_gen_base(DTFS_SB(inode->i_sb));

  WRITE_ONCE(di->write_gen_base, fresh);
  atomic64_set(&di->write_gen, (s64)fresh);
 }
}

/* Hard non-advisory max_dirty_bytes enforcement (never bypasses!). */
static int dtfs_hard_dirty_admit(struct dtfs_sb *sbi, u64 add_bytes)
{
 u64 cap = READ_ONCE(sbi->max_dirty_bytes);
 unsigned long deadline;

 if (!cap)
  return 0;
 deadline = jiffies + msecs_to_jiffies(clamp_t(u32,
             READ_ONCE(sbi->dirty_admit_ms), 50U, 300000U));
 for (;;) {
  s64 dirty_raw = sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0;
  s64 j_raw = atomic64_read(&sbi->journal_bytes);
  u64 cur = (dirty_raw > 0 ? (u64)dirty_raw : 0) +
            (j_raw > 0 ? (u64)j_raw : 0);

  if (cur + add_bytes <= cap)
   return 0;
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  dtfs_dirty_kick_all(sbi);
  if (sbi->journal_initialized && sbi->journal_wq && j_raw > 0)
   mod_delayed_work(sbi->journal_wq, &sbi->journal_work, 0);
  if (time_after_eq(jiffies, deadline)) {
   atomic64_inc(&sbi->ev_dirty_hard_denied);
   return -EBUSY;
  }
  wait_event_interruptible_timeout(dtfs_pool.budget_wait,
                                   READ_ONCE(sbi->stopping) ||
                                   READ_ONCE(sbi->umounting) ||
                                   ((sbi->budget ? (u64)max_t(s64, atomic64_read(&sbi->budget->dirty_bytes), 0) : 0ULL) +
                                    (u64)max_t(s64, atomic64_read(&sbi->journal_bytes), 0) + add_bytes <= cap),
                                   msecs_to_jiffies(25));
 }
}

static int dtfs_inflight_acquire(struct dtfs_sb *sbi, u64 bytes,
                                 unsigned long deadline)
{
 u32 max_rpcs = READ_ONCE(sbi->max_inflight_rpcs);
 u64 max_bytes = READ_ONCE(sbi->max_inflight_bytes);

 if (!max_rpcs && !max_bytes)
  return 0;
 for (;;) {
  bool rpc_ok = !max_rpcs;
  bool bytes_ok = !max_bytes;

  if (max_rpcs) {
   int cur = atomic_read(&sbi->inflight_rpcs);

   if (cur < (int)max_rpcs &&
       atomic_cmpxchg(&sbi->inflight_rpcs, cur, cur + 1) == cur)
    rpc_ok = true;
  }
  if (rpc_ok && max_bytes) {
   s64 cur_b = atomic64_read(&sbi->inflight_bytes);

   if (cur_b < 0)
    cur_b = 0;
   if ((u64)cur_b + bytes <= max_bytes || (cur_b == 0 && bytes > max_bytes)) {
    if (atomic64_cmpxchg(&sbi->inflight_bytes, cur_b,
                         cur_b + (s64)bytes) == cur_b)
     bytes_ok = true;
   }
   if (!bytes_ok && max_rpcs) {
    atomic_dec(&sbi->inflight_rpcs);
    wake_up(&sbi->inflight_wait);
   }
  }
  if (rpc_ok && bytes_ok)
   return 0;
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  if (deadline && time_after_eq(jiffies, deadline)) {
   atomic64_inc(&sbi->ev_inflight_denied);
   return -EBUSY;
  }
  wait_event_interruptible_timeout(sbi->inflight_wait,
                                   READ_ONCE(sbi->stopping) ||
                                   (!max_rpcs || atomic_read(&sbi->inflight_rpcs) < (int)max_rpcs),
                                   msecs_to_jiffies(10));
 }
}

static void dtfs_inflight_release(struct dtfs_sb *sbi, u64 bytes)
{
 if (READ_ONCE(sbi->max_inflight_rpcs))
  atomic_dec_if_positive(&sbi->inflight_rpcs);
 if (READ_ONCE(sbi->max_inflight_bytes) && bytes)
  dtfs_atomic64_clamp_sub(&sbi->inflight_bytes, bytes, false);
 if (wq_has_sleeper(&sbi->inflight_wait))
  wake_up_all(&sbi->inflight_wait);
}

static void dtfs_gcra_reinit(struct dtfs_sb *sbi)
{
 u64 ri, wi, mi, rb, wb;

 spin_lock(&sbi->gcra_lock);
 ri = READ_ONCE(sbi->read_iops);
 wi = READ_ONCE(sbi->write_iops);
 mi = READ_ONCE(sbi->meta_iops);
 rb = READ_ONCE(sbi->read_bytes_per_sec);
 wb = READ_ONCE(sbi->write_bytes_per_sec);
 dtfs_gcra_init(&sbi->gcra_read_iops, ri, ri ? max_t(u64, ri / 10, 4ULL) : 0);
 dtfs_gcra_init(&sbi->gcra_write_iops, wi, wi ? max_t(u64, wi / 10, 4ULL) : 0);
 dtfs_gcra_init(&sbi->gcra_meta_iops, mi, mi ? max_t(u64, mi / 10, 8ULL) : 0);
 dtfs_gcra_init(&sbi->gcra_read_bw, rb, rb ? max_t(u64, rb / 10, 65536ULL) : 0);
 dtfs_gcra_init(&sbi->gcra_write_bw, wb, wb ? max_t(u64, wb / 10, 65536ULL) : 0);
 spin_unlock(&sbi->gcra_lock);
}

static int dtfs_gcra_wait(struct dtfs_sb *sbi, struct dtfs_gcra *g,
                          u64 units, unsigned long deadline)
{
 u64 wait_ns = 0;

 if (!units)
  return 0;
 for (;;) {
  u64 now = ktime_get_ns();
  bool admitted;

  spin_lock(&sbi->gcra_lock);
  if (!g->rate_per_sec) {
   spin_unlock(&sbi->gcra_lock);
   return 0;
  }
  admitted = dtfs_gcra_check_ns(g, now, units, &wait_ns);
  spin_unlock(&sbi->gcra_lock);
  if (admitted)
   return 0;
  atomic64_inc(&sbi->ev_qos_throttled);
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  if (deadline && time_after_eq(jiffies, deadline))
   return -EAGAIN;
  {
   u64 cap_ns = min_t(u64, wait_ns, 100ULL * NSEC_PER_MSEC);
   ktime_t expires = ns_to_ktime(now + cap_ns);

   set_current_state(TASK_INTERRUPTIBLE);
   schedule_hrtimeout(&expires, HRTIMER_MODE_ABS);
   __set_current_state(TASK_RUNNING);
  }
 }
}

static int dtfs_qos_pace_io(struct dtfs_sb *sbi, bool write, u64 bytes,
                            unsigned long deadline)
{
 int ret;

 ret = dtfs_gcra_wait(sbi,
                      write ? &sbi->gcra_write_iops : &sbi->gcra_read_iops,
                      1, deadline);
 if (ret)
  return ret;
 if (bytes)
  ret = dtfs_gcra_wait(sbi,
                       write ? &sbi->gcra_write_bw : &sbi->gcra_read_bw,
                       bytes, deadline);
 return ret;
}

static int dtfs_qos_pace_meta(struct dtfs_sb *sbi, unsigned long deadline)
{
 return dtfs_gcra_wait(sbi, &sbi->gcra_meta_iops, 1, deadline);
}

static int dtfs_quota_check_bytes(struct dtfs_sb *sbi, u64 add_bytes)
{
 u64 q = READ_ONCE(sbi->quota_bytes);

 if (!q || !add_bytes)
  return 0;
 if ((u64)max_t(s64, atomic64_read(&sbi->quota_used_bytes), 0) + add_bytes > q) {
  atomic64_inc(&sbi->ev_quota_denied);
  return -EDQUOT;
 }
 return 0;
}

static int dtfs_quota_check_inodes(struct dtfs_sb *sbi, u64 add_inodes)
{
 u64 q = READ_ONCE(sbi->quota_inodes);

 if (!q || !add_inodes)
  return 0;
 if ((u64)max_t(s64, atomic64_read(&sbi->quota_used_inodes), 0) + add_inodes > q) {
  atomic64_inc(&sbi->ev_quota_denied);
  return -ENOSPC;
 }
 return 0;
}

static int dtfs_open_files_acquire(struct dtfs_sb *sbi)
{
 u32 lim = READ_ONCE(sbi->max_open_files);

 if (!lim) {
  atomic_inc(&sbi->open_files_live);
  return 0;
 }
 for (;;) {
  int cur = atomic_read(&sbi->open_files_live);

  if (cur >= (int)lim) {
   atomic64_inc(&sbi->ev_open_files_denied);
   return -EMFILE;
  }
  if (atomic_cmpxchg(&sbi->open_files_live, cur, cur + 1) == cur)
   return 0;
 }
}

static void dtfs_open_files_release(struct dtfs_sb *sbi)
{
 atomic_dec_if_positive(&sbi->open_files_live);
}

static int dtfs_acl_replace_table(struct dtfs_sb *sbi, u32 mode, u32 def_eff,
                                  const struct dtfs_acl_rule_pod *rules,
                                  u32 count)
{
 struct dtfs_acl_table *ntbl, *old;

 if (mode > DTFS_ACL_MODE_AUDIT || def_eff > DTFS_ACL_EFFECT_ALLOW ||
     count > DTFS_ACL_MAX_RULES)
  return -EINVAL;
 ntbl = kvzalloc(struct_size(ntbl, rules, count), GFP_KERNEL);
 if (!ntbl)
  return -ENOMEM;
 ntbl->count = count;
 if (count && rules)
  memcpy(ntbl->rules, rules, count * sizeof(*rules));
 mutex_lock(&sbi->acl_lock);
 WRITE_ONCE(sbi->acl_mode, mode);
 WRITE_ONCE(sbi->acl_default, def_eff);
 old = rcu_dereference_protected(sbi->acl_table,
                                 lockdep_is_held(&sbi->acl_lock));
 rcu_assign_pointer(sbi->acl_table, ntbl);
 mutex_unlock(&sbi->acl_lock);
 if (old) {
  synchronize_rcu();
  kvfree(old);
 }
 return 0;
}

static int dtfs_acl_check_dentry(struct dtfs_sb *sbi, struct dentry *dentry,
                                 u32 perm)
{
 u32 mode;
 char *buf, *path;
 bool allow;

 if (!sbi || !dentry)
  return 0;
 mode = READ_ONCE(sbi->acl_mode);
 if (mode == DTFS_ACL_MODE_OFF && !(perm & (DTFS_ACL_PERM_WRITE | DTFS_ACL_PERM_DELETE)))
  return 0;
 buf = kmalloc(PATH_MAX, GFP_NOFS | __GFP_NOWARN);
 if (!buf)
  return 0;
 path = dentry_path_raw(dentry, buf, PATH_MAX);
 if (IS_ERR(path)) {
  kfree(buf);
  return 0;
 }
 {
  size_t path_len = strlen(path);

  /* .csidata reserved namespace guard: non-admin writes/deletes refused with -EPERM. */
  if ((perm & (DTFS_ACL_PERM_WRITE | DTFS_ACL_PERM_DELETE)) &&
      dtfs_path_is_csidata_reserved(path, path_len) && !capable(CAP_SYS_ADMIN)) {
   kfree(buf);
   atomic64_inc(&sbi->ev_acl_denied);
   return -EPERM;
  }
  if (mode == DTFS_ACL_MODE_OFF) {
   kfree(buf);
   return 0;
  }
  rcu_read_lock();
  {
   struct dtfs_acl_table *tbl = rcu_dereference(sbi->acl_table);
   u32 uid = from_kuid(&init_user_ns, current_fsuid());
   u32 gid = from_kgid(&init_user_ns, current_fsgid());
   u32 def_eff = READ_ONCE(sbi->acl_default);

   allow = dtfs_acl_eval_rules(tbl ? tbl->rules : NULL,
                               tbl ? tbl->count : 0,
                               def_eff, path, path_len, uid, gid, perm);
  }
  rcu_read_unlock();
 }
 if (!allow) {
  if (mode == DTFS_ACL_MODE_AUDIT) {
   atomic64_inc(&sbi->ev_acl_audited);
   pr_info_ratelimited("dtfs: acl audit deny mount_id=%llu path=%s perm=0x%x uid=%u\n",
                       sbi->mount_id, path, perm,
                       from_kuid(&init_user_ns, current_fsuid()));
   kfree(buf);
   return 0;
  }
  atomic64_inc(&sbi->ev_acl_denied);
  kfree(buf);
  return -EACCES;
 }
 kfree(buf);
 return 0;
}

static void dtfs_clean_lru_touch(struct inode *inode)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);

 if (!S_ISREG(inode->i_mode) || READ_ONCE(sbi->stopping) ||
     READ_ONCE(sbi->umounting))
  return;
 if (atomic_read(&di->open_refs) > 0 || di->dirty_listed ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
  return;
 spin_lock(&sbi->clean_lru_lock);
 di->last_touch_jiffies = jiffies;
 if (di->on_clean_lru)
  list_move_tail(&di->clean_lru_node, &sbi->clean_lru);
 else {
  list_add_tail(&di->clean_lru_node, &sbi->clean_lru);
  di->on_clean_lru = true;
 }
 spin_unlock(&sbi->clean_lru_lock);
}

static void dtfs_clean_lru_del(struct inode *inode)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);

 if (!sbi)
  return;
 spin_lock(&sbi->clean_lru_lock);
 if (di->on_clean_lru) {
  list_del_init(&di->clean_lru_node);
  di->on_clean_lru = false;
 }
 spin_unlock(&sbi->clean_lru_lock);
}

/* Targeted clean-unopened dentry/inode trimmer (FUSE v2 2s steady-state model):
 * prunes cold clean unopened file aliases via d_prune_aliases() without doing a
 * stop-the-world shrink_dcache_sb() that thrashes directory snapshots. */
static unsigned int dtfs_meta_trim_targeted(struct dtfs_sb *sbi,
                                            unsigned int max_prune,
                                            bool ignore_grace)
{
 struct inode *batch[64];
 unsigned long grace = msecs_to_jiffies(clamp_t(uint,
                       READ_ONCE(dtfs_dentry_grace_ms), 0U, 600000U));
 unsigned int total_pruned = 0;

 if (!sbi || !sbi->sb || READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return 0;
 while (total_pruned < max_prune) {
  unsigned int count = 0, i;
  struct dtfs_inode *di, *tmp;

  spin_lock(&sbi->clean_lru_lock);
  list_for_each_entry_safe(di, tmp, &sbi->clean_lru, clean_lru_node) {
   struct inode *inode = &di->vfs;

   if (count >= ARRAY_SIZE(batch) || total_pruned + count >= max_prune)
    break;
   if (!ignore_grace && time_before(jiffies, di->last_touch_jiffies + grace))
    break;
   list_del_init(&di->clean_lru_node);
   di->on_clean_lru = false;
   if ((inode->i_state & (I_FREEING | I_WILL_FREE | I_NEW)) ||
       atomic_read(&di->open_refs) > 0 || di->dirty_listed ||
       mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
       mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
    continue;
   if (!igrab(inode))
    continue;
   batch[count++] = inode;
  }
  spin_unlock(&sbi->clean_lru_lock);
  if (!count)
   break;
  for (i = 0; i < count; i++) {
   struct inode *bi = batch[i];

   if (atomic_read(&DTFS_I(bi)->open_refs) == 0 &&
       !DTFS_I(bi)->dirty_listed &&
       !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_DIRTY) &&
       !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
    invalidate_mapping_pages(bi->i_mapping, 0, -1);
    d_prune_aliases(bi);
    total_pruned++;
   }
   iput(bi);
  }
  cond_resched();
 }
 if (total_pruned)
  atomic64_add(total_pruned, &sbi->ev_meta_trim_pruned);
 return total_pruned;
}

static void dtfs_meta_trim_work_fn(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(to_delayed_work(work),
                                    struct dtfs_sb, meta_trim_work);
 u64 live_inodes, live_dentries, max_inodes, max_dentries;
 bool over_cap;

 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return;
 live_inodes = sbi->budget ? (u64)max_t(s64, atomic64_read(&sbi->budget->inodes_live), 0) : 0;
 live_dentries = (u64)max_t(s64, atomic64_read(&sbi->cached_dentries), 0);
 max_inodes = READ_ONCE(sbi->max_cached_inodes);
 max_dentries = READ_ONCE(sbi->max_cached_dentries);
 over_cap = (max_inodes && live_inodes > max_inodes) ||
            (max_dentries && live_dentries > max_dentries);
 if (over_cap || !list_empty(&sbi->clean_lru))
  (void)dtfs_meta_trim_targeted(sbi, over_cap ? 1024U : 256U, over_cap);
 if (!READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting))
  queue_delayed_work(system_unbound_wq, &sbi->meta_trim_work,
                     msecs_to_jiffies(2000));
}
/* Pressure strategy (2026-11-11 revision): a pressured budget is waited
 * out, not failed.  Waiters sleep interruptibly in dtfs_budget_wait() and
 * every budget byte returned anywhere on the node (page eviction, inode or
 * link teardown, unmount) wakes them through dtfs_pool.budget_wait, so
 * admission retries the moment writeback/eviction makes progress.
 * Diagnostics are throttled per site and carry the accounting that explains
 * the stall; never one line per retry. */
enum dtfs_pressure_site {
 DTFS_PRESSURE_WRITE,
 DTFS_PRESSURE_READ,
 DTFS_PRESSURE_META,
 DTFS_PRESSURE_FSYNC,
};
static const char *const dtfs_pressure_site_names[] = {
 [DTFS_PRESSURE_WRITE] = "write",
 [DTFS_PRESSURE_READ] = "read",
 [DTFS_PRESSURE_META] = "meta",
 [DTFS_PRESSURE_FSYNC] = "fsync",
};
static unsigned long dtfs_pressure_log_at[ARRAY_SIZE(dtfs_pressure_site_names)];
static void dtfs_pressure_report(struct dtfs_sb *sbi, unsigned int site,
                                 unsigned long waited_ms, u64 amount)
{
 unsigned long now = jiffies;
 if (time_before(now, READ_ONCE(dtfs_pressure_log_at[site]) +
                       msecs_to_jiffies(DTFS_PRESSURE_LOG_INTERVAL_MS)))
  return;
 WRITE_ONCE(dtfs_pressure_log_at[site], now);
 pr_warn("dtfs: mount_id=%llu pressure site=%s waited_ms=%lu charge=%llu budget_used=%lld budget_cap=%llu pool_used=%lld pool_cap=%llu pool_avail=%llu live_inodes=%lld charged_pages=%lld dirty_inodes=%u\n",
         sbi->mount_id, dtfs_pressure_site_names[site], waited_ms, amount,
         atomic64_read(&sbi->budget->used), sbi->cache_bytes,
         atomic64_read(&dtfs_pool.used), READ_ONCE(dtfs_pool.cap),
         dtfs_pool_available(), atomic64_read(&sbi->budget->inodes_live),
         (long long)(atomic64_read(&sbi->budget->used) >> PAGE_SHIFT),
         READ_ONCE(sbi->dirty_count));
}
static void dtfs_pressure_maybe_report(struct dtfs_sb *sbi, unsigned int site,
                                       unsigned long op_start, u64 amount)
{
 unsigned long waited = jiffies_to_msecs(jiffies - op_start);
 if (waited >= DTFS_PRESSURE_LOG_AFTER_MS)
  dtfs_pressure_report(sbi, site, waited, amount);
}
/* One operation's aggregate wait (callers track whether it ever slept). */
static void dtfs_pressure_note_wait(struct dtfs_sb *sbi, unsigned long op_start)
{
 unsigned long ms = jiffies_to_msecs(jiffies - op_start);
 atomic64_inc(&sbi->ev_pressure_waits);
 atomic64_add(ms, &sbi->ev_pressure_wait_ms_total);
 if (ms > atomic64_read(&sbi->ev_pressure_wait_ms_max))
  atomic64_set(&sbi->ev_pressure_wait_ms_max, ms);
}
static unsigned long dtfs_pressure_deadline(void)
{
 unsigned int ms = clamp_t(unsigned int, READ_ONCE(dtfs_pressure_wait_ms),
                           DTFS_PRESSURE_WAIT_MS_MIN, DTFS_PRESSURE_WAIT_MS_MAX);
 return jiffies + msecs_to_jiffies(ms);
}
/* Force-charge past every budget bound: only for charges without an errno
 * channel (inode allocation), where the C11 contract forbids ENOMEM. */
static void dtfs_charge_force(struct dtfs_sb *sbi, u64 amount)
{
 atomic64_add(amount, &sbi->budget->used);
 atomic64_add(amount, &dtfs_pool.used);
 if (atomic64_read(&dtfs_pool.used) > atomic64_read(&dtfs_pool.peak))
  atomic64_set(&dtfs_pool.peak, atomic64_read(&dtfs_pool.used));
 atomic64_inc(&sbi->ev_charge_forced);
}
/* Pool reserve with a floor: the charge is refused when it would bring the
 * pool within `floor` bytes of its cap.  Page charges use this to keep the
 * metadata floor (and, for buffered pages, the direct-I/O floor) out of the
 * page cache's reach, so an inode/OPEN admission never has to wait behind a
 * pool the page cache filled to the last byte.  Metadata charges use
 * floor=0 (D2/R9 semantics unchanged). */
static int dtfs_pool_reserve_floor(u64 amount, u64 floor)
{
 s64 old, next;
 u64 cap = READ_ONCE(dtfs_pool.cap);
 u64 limit;

 if (floor > cap)
  floor = cap;
 limit = cap - floor;
 for (;;) {
  old = atomic64_read(&dtfs_pool.used);
  if (old < 0) {
   atomic64_cmpxchg(&dtfs_pool.used, old, 0);
   continue;
  }
  if (amount > limit || old > (s64)(limit - amount))
   return -ENOMEM;
  next = old + amount;
  if (atomic64_cmpxchg(&dtfs_pool.used, old, next) == old)
   break;
 }
 if (next > atomic64_read(&dtfs_pool.peak))
  atomic64_set(&dtfs_pool.peak, next);
 return 0;
}
static void dtfs_pool_release(u64 amount)
{
 atomic64_sub(amount, &dtfs_pool.used);
 atomic64_inc(&dtfs_pool.budget_wake_seq);
 /* Progress wake: every byte returned by writeback-driven eviction, inode
  * or link teardown, or unmount lets pressure waiters retry immediately
  * instead of sleeping out their backoff.  Gated so an uncontended release
  * costs one atomic load. */
 if (waitqueue_active(&dtfs_pool.budget_wait))
  wake_up_all(&dtfs_pool.budget_wait);
}
static int dtfs_reserve_local(struct dtfs_sb *sbi, u64 amount)
{
 s64 old, next;
 for (;;) {
  old = atomic64_read(&sbi->budget->used);
  if (old < 0) {
   /* Accounting corruption must never brick the mount: a permanently
    * negative `used` used to make every reserve fail with ENOMEM, which
    * surfaces as endless EBUSY backpressure on every path.  Reset and
    * count it instead. */
   if (atomic64_cmpxchg(&sbi->budget->used, old, 0) == old)
    atomic64_inc(&sbi->ev_budget_resets);
   continue;
  }
  if (amount > sbi->cache_bytes || old > sbi->cache_bytes - amount)
   return -ENOMEM;
  next = old + amount;
  if (atomic64_cmpxchg(&sbi->budget->used, old, next) == old)
   break;
 }
 /* Strict-cap evidence: the peak must never exceed cache_bytes. */
 if (next > atomic64_read(&sbi->ev_mem_peak))
  atomic64_set(&sbi->ev_mem_peak, next);
 return 0;
}
static void dtfs_unreserve_local(struct dtfs_sb *sbi, u64 amount)
{
 atomic64_sub(amount, &sbi->budget->used);
}
/* Two-level charge: the mount's own cap first, then the node pool (with an
 * optional floor kept free in the pool).  A pool refusal rolls the local
 * charge back, so a mount can never exceed either bound and the node can
 * never exceed the pool. */
static int dtfs_reserve_floor(struct dtfs_sb *sbi, u64 amount, u64 floor)
{
 int ret = dtfs_reserve_local(sbi, amount);
 if (ret)
  return ret;
 ret = dtfs_pool_reserve_floor(amount, floor);
 if (ret) {
  dtfs_unreserve_local(sbi, amount);
  return ret;
 }
 return 0;
}
static int dtfs_reserve(struct dtfs_sb *sbi, u64 amount)
{
 return dtfs_reserve_floor(sbi, amount, 0);
}
static void dtfs_unreserve(struct dtfs_sb *sbi, u64 amount)
{
 dtfs_unreserve_local(sbi, amount);
 dtfs_pool_release(amount);
}
static void dtfs_budget_put(struct dtfs_budget *budget)
{
 if (refcount_dec_and_test(&budget->refs))kfree(budget);
}
static inline unsigned int dtfs_read_worker_count(void)
{
 return clamp_t(unsigned int, READ_ONCE(dtfs_read_workers), 1U, DTFS_READ_WORKERS_MAX);
}
static inline unsigned int dtfs_read_batch_count(void)
{
 return clamp_t(unsigned int, READ_ONCE(dtfs_read_batch_max), 1U, DTFS_BATCH_MAX_ITEMS);
}
static inline unsigned int dtfs_dirty_worker_count(void)
{
 return clamp_t(unsigned int, READ_ONCE(dtfs_dirty_workers), 1U, DTFS_DIRTY_WORKERS);
}
static void dtfs_slot_backoff(struct dtfs_slot *slot)
{
 slot->failures = min(slot->failures + 1, 16U);
 slot->retry_at = jiffies +
                  msecs_to_jiffies(min(50U << min(slot->failures - 1, 5U), 2000U));
}
/* Least-loaded dispatch: every slot carries at most one request, so the pool
 * spreads concurrent RPCs instead of serialising them on one socket.  The
 * rotating cursor stops slot 0 from absorbing every uncontended request. */
/* B10 w16: the permit wait used to be one uninterruptible down_timeout() for
 * the whole remaining request budget.  A faulting reader parked there in D
 * ignored SIGKILL until the budget expired (up to 30 s); slice the wait so a
 * fatal signal is honoured within a slice while the total stays bounded by
 * the request deadline.  An up() still wakes every slice early. */
#define DTFS_SLOT_WAIT_SLICE_MS 50U
#define DTFS_SCALE_IDLE  0U
#define DTFS_SCALE_BASE  1U
#define DTFS_SCALE_PROBE 2U
#define DTFS_SCALE_BASE_OPS  8U
#define DTFS_SCALE_PROBE_OPS 12U

static enum dtfs_rpc_prio dtfs_opcode_prio(unsigned int op)
{
 switch (op) {
 case DTFS_AUTH:
 case DTFS_HEARTBEAT:
 case DTFS_CLAIM:
 case DTFS_CAPS:
 case DTFS_ENDMOUNT:
 case DTFS_INO_LEASE:
 case DTFS_SNAPSHOT:
 case DTFS_CLONE:
 case DTFS_STATFS:
 case DTFS_USAGE:
 case DTFS_FSYNC:
 case DTFS_DATA_BARRIER:
  return DTFS_PRIO_URGENT;
 case DTFS_WRITE:
 case DTFS_WRITE_BATCH:
 case DTFS_MOUNT_PREFETCH:
  return DTFS_PRIO_BULK;
 case DTFS_READ:
 case DTFS_READ_BATCH:
 default:
  return DTFS_PRIO_CONTROL;
 }
}

static inline bool dtfs_slot_has_waiters_locked(const struct dtfs_slot_pool *pool)
{
 return !list_empty(&pool->waiters[DTFS_PRIO_URGENT]) ||
        !list_empty(&pool->waiters[DTFS_PRIO_CONTROL]) ||
        !list_empty(&pool->waiters[DTFS_PRIO_BULK]);
}

static inline unsigned int dtfs_bulk_slot_cap_locked(const struct dtfs_slot_pool *pool)
{
 unsigned int active = max_t(unsigned int, pool->active_slots, 1U);
 unsigned int reserved;

 if (active <= 2U)
  return active;
 reserved = clamp_t(unsigned int, active / 4U, 1U, 4U);
 return active - reserved;
}

static inline bool dtfs_slot_bulk_allowed_locked(const struct dtfs_slot_pool *pool)
{
 return pool->bulk_permits_inuse < dtfs_bulk_slot_cap_locked(pool);
}

static void dtfs_slot_probe_bump_locked(struct dtfs_sb *sbi,
                                        struct dtfs_slot_pool *pool)
{
 unsigned int max_slots = dtfs_max_budget_slots(sbi, pool);
 unsigned int old_cap = dtfs_bulk_slot_cap_locked(pool);
 unsigned int target_cap = old_cap + max_t(unsigned int, 1U, old_cap / 3U);

 pool->probe_prev_slots = pool->active_slots;
 if (pool->active_slots < max_slots)
  pool->active_slots++;
 while (dtfs_bulk_slot_cap_locked(pool) < target_cap &&
        pool->active_slots < max_slots &&
        !list_empty(&pool->waiters[DTFS_PRIO_BULK]))
  pool->active_slots++;
}

static inline bool dtfs_slot_higher_or_peer_waiting_locked(const struct dtfs_slot_pool *pool,
                                                           enum dtfs_rpc_prio prio)
{
 if (!list_empty(&pool->waiters[DTFS_PRIO_URGENT]))
  return true;
 if (prio != DTFS_PRIO_URGENT &&
     !list_empty(&pool->waiters[DTFS_PRIO_CONTROL]))
  return true;
 if (prio == DTFS_PRIO_BULK &&
     !list_empty(&pool->waiters[DTFS_PRIO_BULK]))
  return true;
 return false;
}

static bool dtfs_slot_wake_one_locked(struct dtfs_sb *sbi,
                                      struct dtfs_slot_pool *pool)
{
 struct dtfs_slot_waiter *w = NULL;
 unsigned int streak_cap = clamp_t(unsigned int,
                                   READ_ONCE(dtfs_param_slot_ctrl_streak),
                                   1U, 256U);
 bool bulk_waiting = !list_empty(&pool->waiters[DTFS_PRIO_BULK]);
 bool bulk_allowed = bulk_waiting && dtfs_slot_bulk_allowed_locked(pool);
 bool preempted = false;

 if (bulk_allowed && pool->ctrl_streak >= streak_cap) {
  w = list_first_entry(&pool->waiters[DTFS_PRIO_BULK],
                       struct dtfs_slot_waiter, node);
  pool->ctrl_streak = 0;
 } else if (!list_empty(&pool->waiters[DTFS_PRIO_URGENT])) {
  w = list_first_entry(&pool->waiters[DTFS_PRIO_URGENT],
                       struct dtfs_slot_waiter, node);
  if (bulk_waiting) {
   pool->ctrl_streak++;
   preempted = true;
  }
 } else if (!list_empty(&pool->waiters[DTFS_PRIO_CONTROL])) {
  w = list_first_entry(&pool->waiters[DTFS_PRIO_CONTROL],
                       struct dtfs_slot_waiter, node);
  if (bulk_waiting) {
   pool->ctrl_streak++;
   preempted = true;
  }
 } else if (bulk_allowed) {
  w = list_first_entry(&pool->waiters[DTFS_PRIO_BULK],
                       struct dtfs_slot_waiter, node);
  pool->ctrl_streak = 0;
 }
 if (!w)
  return false;
 list_del_init(&w->node);
 w->granted = true;
 pool->permits_inuse++;
 if (w->prio == DTFS_PRIO_BULK)
  pool->bulk_permits_inuse++;
 complete(&w->done);
 if (preempted)
  atomic64_inc(&sbi->ev_ctrl_preemptions);
 return true;
}

static void dtfs_slot_scale_reset_win_locked(struct dtfs_slot_pool *pool, u8 state,
                                             u64 now_ns)
{
 pool->scale_state = state;
 if (state != DTFS_SCALE_PROBE)
  pool->probe_prev_slots = 0;
 pool->win_ops = 0;
 pool->win_contended = 0;
 pool->win_units = 0;
 pool->win_total_ns = 0;
 pool->win_rpc_ns = 0;
 pool->win_start_ns = now_ns;
}

static int dtfs_slot_permit_get(struct dtfs_sb *sbi, struct dtfs_slot_pool *pool,
                                enum dtfs_rpc_prio prio,
                                unsigned long deadline, bool *waited_out)
{
 struct dtfs_slot_waiter w;
 u64 last_seq;
 unsigned long stall_since;

 *waited_out = false;
 spin_lock(&pool->queue_lock);
 if (pool->permits_inuse < pool->active_slots &&
     (prio != DTFS_PRIO_BULK || dtfs_slot_bulk_allowed_locked(pool)) &&
     !dtfs_slot_higher_or_peer_waiting_locked(pool, prio)) {
  pool->permits_inuse++;
  if (prio == DTFS_PRIO_BULK)
   pool->bulk_permits_inuse++;
  spin_unlock(&pool->queue_lock);
  return 0;
 }
 if (prio == DTFS_PRIO_BULK &&
     pool->permits_inuse < pool->active_slots &&
     !dtfs_slot_bulk_allowed_locked(pool))
  atomic64_inc(&sbi->ev_ctrl_slot_reserves);
 INIT_LIST_HEAD(&w.node);
 init_completion(&w.done);
 w.prio = (u8)prio;
 w.granted = false;
 list_add_tail(&w.node, &pool->waiters[prio]);
 last_seq = pool->completed_seq;
 stall_since = jiffies;
 *waited_out = true;
 spin_unlock(&pool->queue_lock);

 for (;;) {
  unsigned long left, slice, rem;

  if (fatal_signal_pending(current)) {
   spin_lock(&pool->queue_lock);
   if (w.granted) {
    spin_unlock(&pool->queue_lock);
    return 0;
   }
   list_del_init(&w.node);
   spin_unlock(&pool->queue_lock);
   return -ERESTARTSYS;
  }
  if (time_after_eq(jiffies, deadline)) {
   spin_lock(&pool->queue_lock);
   if (w.granted) {
    spin_unlock(&pool->queue_lock);
    return 0;
   }
   list_del_init(&w.node);
   spin_unlock(&pool->queue_lock);
   return -ETIMEDOUT;
  }
  left = deadline - jiffies;
  slice = min_t(unsigned long, left, msecs_to_jiffies(DTFS_SLOT_WAIT_SLICE_MS));
  rem = wait_for_completion_timeout(&w.done, max_t(unsigned long, 1UL, slice));
  if (rem > 0)
   return 0;
  spin_lock(&pool->queue_lock);
  if (w.granted) {
   spin_unlock(&pool->queue_lock);
   return 0;
  }
  if (pool->completed_seq != last_seq) {
   last_seq = pool->completed_seq;
   stall_since = jiffies;
  } else if (READ_ONCE(dtfs_param_slot_scale_enable) &&
             pool->scale_state != DTFS_SCALE_PROBE &&
             (pool->permits_inuse >= pool->active_slots ||
              (prio == DTFS_PRIO_BULK && !dtfs_slot_bulk_allowed_locked(pool))) &&
             pool->active_slots < dtfs_max_budget_slots(sbi, pool) &&
             time_after_eq(jiffies, pool->scale_backoff_until) &&
             time_after_eq(jiffies,
                           stall_since + msecs_to_jiffies(DTFS_SLOT_WAIT_SLICE_MS))) {
   /* Head-of-line stall escape: every active connection has been pinned inside
    * an in-flight RPC (e.g. long CLONE/SNAPSHOT/cold read) with zero
    * completions across a full wait slice while callers queue behind it.
    * Probe at most +1 connection (guarded by state != PROBE so a frozen/dead
    * network never cascades beyond one probe). */
   u64 now_ns = ktime_get_ns();
   u64 stall_ns = max_t(u64, jiffies_to_nsecs(jiffies - stall_since),
                        (u64)DTFS_SLOT_WAIT_SLICE_MS * NSEC_PER_MSEC);

   pool->base_rate = max_t(u64, div64_u64(NSEC_PER_SEC, stall_ns), 1ULL);
   pool->base_total_ns = stall_ns;
   pool->base_rpc_ns = stall_ns;
   dtfs_slot_probe_bump_locked(sbi, pool);
   dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_PROBE, now_ns);
   stall_since = jiffies;
   while (pool->permits_inuse < pool->active_slots) {
    if (!dtfs_slot_wake_one_locked(sbi, pool))
     break;
   }
   if (w.granted) {
    spin_unlock(&pool->queue_lock);
    return 0;
   }
  }
  spin_unlock(&pool->queue_lock);
 }
}

static void dtfs_slot_permit_put(struct dtfs_sb *sbi,
                                 struct dtfs_slot_pool *pool,
                                 enum dtfs_rpc_prio prio)
{
 spin_lock(&pool->queue_lock);
 pool->completed_seq++;
 WARN_ON_ONCE(pool->permits_inuse == 0);
 if (pool->permits_inuse > 0)
  pool->permits_inuse--;
 if (prio == DTFS_PRIO_BULK) {
  WARN_ON_ONCE(pool->bulk_permits_inuse == 0);
  if (pool->bulk_permits_inuse > 0)
   pool->bulk_permits_inuse--;
 }
 while (pool->permits_inuse < pool->active_slots) {
  if (!dtfs_slot_wake_one_locked(sbi, pool))
   break;
 }
 spin_unlock(&pool->queue_lock);
}

static unsigned int dtfs_live_slot_count(struct dtfs_slot_pool *pool)
{
 unsigned int i, count = 0;

 if (!pool || !pool->slots)
  return 0;
 for (i = 0; i < pool->slots_count; i++) {
  if (READ_ONCE(pool->slots[i].socket))
   count++;
 }
 return count;
}

static void dtfs_slot_scale_abort_probe(struct dtfs_sb *sbi,
                                        struct dtfs_slot_pool *pool)
{
 unsigned int floor = max_t(unsigned int, READ_ONCE(pool->min_slots), 1U);
 unsigned int live = dtfs_live_slot_count(pool);
 bool reaped = false;

 spin_lock(&pool->queue_lock);
 if (pool->active_slots > floor) {
  unsigned int clamp_slots = max_t(unsigned int, floor, live);
  unsigned int target = (pool->scale_state == DTFS_SCALE_PROBE &&
                         pool->probe_prev_slots) ?
   min_t(unsigned int, pool->probe_prev_slots,
         pool->active_slots - 1U) :
   clamp_slots;
  pool->active_slots = max_t(unsigned int, floor,
   min_t(unsigned int, target, clamp_slots));
  pool->scale_backoff_ms = pool->scale_backoff_ms ?
   min(pool->scale_backoff_ms * 2U, 8000U) : 500U;
  pool->scale_backoff_until = jiffies +
   msecs_to_jiffies(pool->scale_backoff_ms);
  dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_IDLE, 0);
  atomic64_inc(&sbi->ev_slot_scale_rollbacks);
  reaped = true;
 }
 spin_unlock(&pool->queue_lock);
 if (reaped && sbi->pool_watch_initialized && !READ_ONCE(sbi->stopping))
  mod_delayed_work(system_unbound_wq, &sbi->pool_watch_work, 0);
}

static void dtfs_slot_note_rpc(struct dtfs_sb *sbi, struct dtfs_slot *slot,
                               u64 rpc_ns, size_t wire_bytes)
{
 struct dtfs_slot_pool *pool = slot->pool;
 u64 now_ns, elapsed_ns, units, total_ns;
 unsigned int gain_pct, max_slots;
 bool kick_reap = false;

 if (!READ_ONCE(dtfs_param_slot_scale_enable))
  return;
 now_ns = ktime_get_ns();
 units = 1ULL + ((u64)wire_bytes >> 16);
 total_ns = slot->cur_wait_ns + max_t(u64, rpc_ns, 1ULL);
 gain_pct = clamp_t(unsigned int, READ_ONCE(dtfs_param_slot_gain_pct), 5U, 100U);
 max_slots = dtfs_max_budget_slots(sbi, pool);

 spin_lock(&pool->queue_lock);
 if (pool->scale_state == DTFS_SCALE_IDLE) {
  if ((slot->cur_waited || dtfs_slot_has_waiters_locked(pool)) &&
      pool->active_slots < max_slots &&
      time_after_eq(jiffies, pool->scale_backoff_until)) {
   dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_BASE,
                                    now_ns > rpc_ns ? now_ns - rpc_ns : now_ns);
   pool->win_ops = 1;
   pool->win_contended = 1;
   pool->win_units = units;
   pool->win_total_ns = total_ns;
   pool->win_rpc_ns = max_t(u64, rpc_ns, 1ULL);
  }
  spin_unlock(&pool->queue_lock);
  return;
 }

 pool->win_ops++;
 if (slot->cur_waited || dtfs_slot_has_waiters_locked(pool))
  pool->win_contended++;
 pool->win_units += units;
 pool->win_total_ns += total_ns;
 pool->win_rpc_ns += max_t(u64, rpc_ns, 1ULL);

 if (pool->scale_state == DTFS_SCALE_BASE &&
     pool->win_ops >= DTFS_SCALE_BASE_OPS) {
  if (pool->win_contended * 2U < pool->win_ops ||
      pool->active_slots >= max_slots) {
   dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_IDLE, now_ns);
  } else {
   elapsed_ns = max_t(u64, now_ns - pool->win_start_ns, 1000ULL);
   pool->base_rate = div64_u64(pool->win_units * NSEC_PER_SEC,
                               elapsed_ns);
   if (!pool->base_rate)
    pool->base_rate = 1;
   pool->base_total_ns = max_t(u64,
    div_u64(pool->win_total_ns, pool->win_ops), 1ULL);
   pool->base_rpc_ns = max_t(u64,
    div_u64(pool->win_rpc_ns, pool->win_ops), 1ULL);
   dtfs_slot_probe_bump_locked(sbi, pool);
   dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_PROBE, now_ns);
   while (pool->permits_inuse < pool->active_slots) {
    if (!dtfs_slot_wake_one_locked(sbi, pool))
     break;
   }
  }
 } else if (pool->scale_state == DTFS_SCALE_PROBE &&
            pool->win_ops >= DTFS_SCALE_PROBE_OPS) {
  u64 probe_rate, probe_total_ns, probe_rpc_ns;
  bool rate_gain, lat_gain;

  elapsed_ns = max_t(u64, now_ns - pool->win_start_ns, 1000ULL);
  probe_rate = div64_u64(pool->win_units * NSEC_PER_SEC, elapsed_ns);
  probe_total_ns = max_t(u64,
   div_u64(pool->win_total_ns, pool->win_ops), 1ULL);
  probe_rpc_ns = max_t(u64,
   div_u64(pool->win_rpc_ns, pool->win_ops), 1ULL);

  rate_gain = (probe_rate * 100ULL >=
               pool->base_rate * (u64)(100U + gain_pct));
  lat_gain = (probe_total_ns * 100ULL <=
              pool->base_total_ns * (u64)(100U - min(gain_pct, 95U))) &&
             (probe_rpc_ns * 100ULL <= pool->base_rpc_ns * 130ULL);

  if (rate_gain || lat_gain) {
   atomic64_inc(&sbi->ev_slot_scale_ups);
   pool->scale_backoff_ms = 0;
   pool->scale_backoff_until = 0;
   if (dtfs_slot_has_waiters_locked(pool) &&
       pool->active_slots < max_slots) {
    pool->base_rate = max_t(u64, probe_rate, 1ULL);
    pool->base_total_ns = probe_total_ns;
    pool->base_rpc_ns = probe_rpc_ns;
    dtfs_slot_probe_bump_locked(sbi, pool);
    dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_PROBE, now_ns);
    while (pool->permits_inuse < pool->active_slots) {
     if (!dtfs_slot_wake_one_locked(sbi, pool))
      break;
    }
   } else {
    dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_IDLE, now_ns);
   }
  } else {
   unsigned int floor = max_t(unsigned int, pool->min_slots, 1U);

   if (pool->active_slots > floor) {
    unsigned int target = pool->probe_prev_slots ?
     pool->probe_prev_slots : pool->active_slots - 1U;
    pool->active_slots = max_t(unsigned int, floor,
     min_t(unsigned int, target, pool->active_slots - 1U));
   }
   pool->scale_backoff_ms = pool->scale_backoff_ms ?
    min(pool->scale_backoff_ms * 2U, 8000U) : 500U;
   pool->scale_backoff_until = jiffies +
    msecs_to_jiffies(pool->scale_backoff_ms);
   dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_IDLE, now_ns);
   atomic64_inc(&sbi->ev_slot_scale_rollbacks);
   kick_reap = true;
  }
 }
 spin_unlock(&pool->queue_lock);
 if (kick_reap && sbi->pool_watch_initialized && !READ_ONCE(sbi->stopping))
  mod_delayed_work(system_unbound_wq, &sbi->pool_watch_work, 0);
}

static bool dtfs_has_live_slot(struct dtfs_slot_pool *pool)
{
 unsigned int i;

 if (!pool || !pool->slots)
  return false;
 for (i = 0; i < pool->slots_count; i++) {
  if (READ_ONCE(pool->slots[i].socket))
   return true;
 }
 return false;
}

static struct dtfs_slot *dtfs_slot_get_ext(struct dtfs_sb *sbi,
                                           struct dtfs_slot_pool *pool,
                                           enum dtfs_rpc_prio prio,
                                           unsigned long deadline,
                                           bool prefer_connected)
{
 unsigned int i, pass, limit;
 bool waited = false;
 s64 slot_ns = 0;
 int ret;

 if (READ_ONCE(sbi->stopping))
  return ERR_PTR(-ESHUTDOWN);
 if (time_after_eq(jiffies, deadline))
  return ERR_PTR(-ETIMEDOUT);
 {
  ktime_t slot_t0 = ktime_get();

  ret = dtfs_slot_permit_get(sbi, pool, prio, deadline, &waited);
  slot_ns = ktime_to_ns(ktime_sub(ktime_get(), slot_t0));
  if (waited && slot_ns > 0) {
   atomic64_add(slot_ns, &sbi->ev_slot_wait_ns);
   if (slot_ns > atomic64_read(&sbi->ev_slot_wait_ns_max))
    atomic64_set(&sbi->ev_slot_wait_ns_max, slot_ns);
  }
 }
 if (ret)
  return ERR_PTR(ret == -ETIME ? -ETIMEDOUT : ret);

 /* Lowest-index connected slot first on default single-slot-first mounts
  * (slot[0] on every uncontended mount so surplus slots go idle and shrink);
  * when an explicit min_slots > 1 floor is configured, rotate across the
  * floor so fixed multi-slot tests spread across [0..min_slots).
  * When prefer_connected is set and live slots exist, never touch
  * disconnected surplus slots. */
 {
  bool connected_only = prefer_connected && dtfs_has_live_slot(pool);
  unsigned int max_passes = connected_only ? 1U : 4U;

  for (pass = 0; pass < max_passes; pass++) {
   unsigned int start = 0;
   bool rr_floor = (pool->min_slots > 1U && !prefer_connected);

   limit = (pass < 2 && !prefer_connected) ?
           max_t(unsigned int, READ_ONCE(pool->active_slots), 1U) :
           pool->slots_count;
   if (limit > pool->slots_count)
    limit = pool->slots_count;
   if (rr_floor && limit > 1U)
    start = (unsigned int)atomic_inc_return(&pool->cursor) % limit;
   for (i = 0; i < limit; i++) {
    unsigned int idx = (start + i) % limit;
    struct dtfs_slot *slot = &pool->slots[idx];

    if ((connected_only || (pass == 0 && !rr_floor) ||
         (prefer_connected && pass == 2)) &&
        !READ_ONCE(slot->socket))
     continue;
    if ((pass == 1 || (pass == 0 && rr_floor)) && !connected_only &&
        !READ_ONCE(slot->socket) &&
        time_before(jiffies, READ_ONCE(slot->retry_at)))
     continue;
    if (mutex_trylock(&slot->lock)) {
     slot->deadline = deadline;
     slot->held_since = jiffies;
     slot->cur_waited = waited;
     slot->cur_wait_ns = waited && slot_ns > 0 ? (u64)slot_ns : 0;
     slot->cur_prio = (u8)prio;
     return slot;
    }
   }
  }
 }
 dtfs_slot_permit_put(sbi, pool, prio);
 return ERR_PTR(-EAGAIN);
}
static __maybe_unused struct dtfs_slot *dtfs_slot_get(struct dtfs_sb *sbi, unsigned long deadline)
{
 return dtfs_slot_get_ext(sbi, &sbi->ctrl_pool, DTFS_PRIO_CONTROL, deadline, false);
}
static void dtfs_slot_put(struct dtfs_sb *sbi, struct dtfs_slot *slot)
{
 struct dtfs_slot_pool *pool = slot->pool;
 enum dtfs_rpc_prio prio = (enum dtfs_rpc_prio)slot->cur_prio;

 WRITE_ONCE(slot->last_used, jiffies);
 if (slot->held_since) {
  s64 held_ns = (s64)jiffies_to_nsecs(jiffies - slot->held_since);

  slot->held_since = 0;
  if (held_ns > atomic64_read(&sbi->ev_slot_hold_ns_max))
   atomic64_set(&sbi->ev_slot_hold_ns_max, held_ns);
 }
 mutex_unlock(&slot->lock);
 dtfs_slot_permit_put(sbi, pool, prio);
}
/* G11 W7 (thaw recovery diagnostics): read-only snapshot of an RPC slot
 * pool.  A permit held past any request deadline is a leak that pins the
 * whole lane; the stall message reports the oldest hold. */
static void dtfs_slot_diag_pool(struct dtfs_slot_pool *pool,
                                unsigned int *inuse,
                                unsigned long *oldest_ms,
                                unsigned int *established)
{
 unsigned int i, used = 0, est = 0;
 unsigned long oldest = 0;

 if (pool && pool->slots) {
  for (i = 0; i < pool->slots_count; i++) {
   struct dtfs_slot *slot = &pool->slots[i];
   unsigned long held;

   if (READ_ONCE(slot->socket))
    est++;
   if (!slot->held_since)
    continue;
   used++;
   held = jiffies - slot->held_since;
   if (time_after(held, oldest))
    oldest = held;
  }
 }
 *inuse = used;
 *oldest_ms = jiffies_to_msecs(oldest);
 if (established)
  *established = est;
}
static void dtfs_slot_diag(struct dtfs_sb *sbi, unsigned int *inuse,
                           unsigned long *oldest_ms, unsigned int *established)
{
 dtfs_slot_diag_pool(&sbi->ctrl_pool, inuse, oldest_ms, established);
}

static void dtfs_disconnect(struct dtfs_slot *slot)
{
 if (slot->socket) {
  kernel_sock_shutdown(slot->socket, SHUT_RDWR);
  sock_release(slot->socket);
  slot->socket = NULL;
 }
}

static void dtfs_surplus_slot_release_locked(struct dtfs_sb *sbi,
                                             struct dtfs_slot *slot)
{
 struct dtfs_slot_pool *pool = slot->pool;
 unsigned int floor = max_t(unsigned int, pool->min_slots, 1U);

 dtfs_disconnect(slot);
 if (slot >= &pool->slots[floor]) {
  if (slot->buffer) {
   kvfree(slot->buffer);
   slot->buffer = NULL;
  }
  if (slot->charged) {
   dtfs_unreserve(sbi, dtfs_pool_surplus_slot_cost(sbi, pool));
   slot->charged = false;
  }
 }
}
/* Header and payload go out in one sendmsg (two kvecs): before this, the
 * 56-byte header and a small payload were separate sends and Nagle held the
 * second segment until the delayed ACK (~40 ms).  TCP_NODELAY is also set on
 * the socket; both are required for the A2/A9 latency budgets. */
static bool dtfs_signal_retryable(int ret)
{
 return ret == -ERESTARTSYS || ret == -ERESTARTNOINTR ||
        ret == -ERESTARTNOHAND || ret == -EINTR;
}
/* B12 (2026-11-19): a peer, LB or NAT may close an idle connection at any
 * time; the next exchange on that ESTABLISHED-but-dead socket fails with a
 * transport errno.  dtfs_exchange() already drops the socket on every such
 * failure, so the recovery is deterministic: acquire a slot again (the
 * connect path re-runs AUTH/CLAIM/CAPS and reconnects), then resend.  This
 * is a transport classification only -- callers decide whether their op is
 * safe to resend (reads and retry-safe RPCs are; namespace mutations are
 * not, see dtfs_rpc_transport_retry_safe()). */
static bool dtfs_transport_retryable(int ret)
{
 return ret == -ECONNRESET || ret == -EPIPE || ret == -ETIMEDOUT ||
        ret == -ENOTCONN || ret == -EHOSTUNREACH || ret == -ENETUNREACH ||
        ret == -ECONNREFUSED;
}
static int dtfs_send_msg(struct dtfs_sb *sbi, struct dtfs_slot *slot,
                         const void *header, size_t hlen,
                         const void *payload, size_t plen)
{
 struct msghdr msg = { .msg_flags = MSG_NOSIGNAL };
 struct kvec vec[2];
 size_t total = hlen + plen;
 unsigned int index = 0;
 bool is_lo = ipv4_is_loopback(slot->pool->address.sin_addr.s_addr);
 int ret;
 if (!total)
  return 0;
 if (!slot->bw_exempt && plen) {
  atomic64_t *tat = (is_lo && !READ_ONCE(dtfs_host_link_mbps)) ?
                    &dtfs_pool.host_bw.lo_tx_tat_ns :
                    &dtfs_pool.host_bw.tx_tat_ns;
  dtfs_host_bw_pace(tat, &dtfs_pool.host_bw.tx_bytes, total, false, is_lo,
                    slot->deadline);
 }
 vec[0].iov_base = (void *)header;
 vec[0].iov_len = hlen;
 vec[1].iov_base = (void *)payload;
 vec[1].iov_len = plen;
 while (total) {
  if (time_after_eq(jiffies, slot->deadline))
   return -ETIMEDOUT;
  slot->socket->sk->sk_sndtimeo = max_t(long, 1, slot->deadline-jiffies);
  ret = kernel_sendmsg(slot->socket, &msg, &vec[index], plen ? 2 - index : 1 - index, total);
  if (ret <= 0) {
   /* Runtime preemption signals (Go's SIGURG) and other non-fatal signals
    * interrupt socket waits; the partial progress above is preserved, so
    * retry until the deadline instead of surfacing EINTR to userspace.
    * Fatal signals still abort. */
   if (ret && dtfs_signal_retryable(ret) && !fatal_signal_pending(current))
    continue;
   /* A blocking send bounded by sk_sndtimeo (= the request deadline) reports
    * its timeout as -EAGAIN.  Surface the budget exhaustion as the transport
    * timeout it is: an -EAGAIN here used to look like ordinary retryable
    * backpressure. */
   if (ret == -EAGAIN)
    return -ETIMEDOUT;
   return ret ? ret : -EPIPE;
  }
  atomic64_add(ret, &sbi->rpc_tx_bytes);
  total -= ret;
  while (ret && index < (plen ? 2U : 1U)) {
   if ((size_t)ret < vec[index].iov_len) {
    vec[index].iov_base = (char *)vec[index].iov_base + ret;
    vec[index].iov_len -= ret;
    ret = 0;
   } else {
    ret -= vec[index].iov_len;
    vec[index].iov_len = 0;
    index++;
   }
  }
 }
 return 0;
}
static int dtfs_recv(struct dtfs_sb *sbi, struct dtfs_slot *slot, void *data,
                     size_t len)
{
 struct msghdr msg = {0};
 struct kvec vec;
 size_t orig_len = len;
 bool is_lo = ipv4_is_loopback(slot->pool->address.sin_addr.s_addr);
 int ret;
 while (len) {
  if (time_after_eq(jiffies, slot->deadline))
   return -ETIMEDOUT;
  slot->socket->sk->sk_rcvtimeo = max_t(long, 1, slot->deadline-jiffies);
  vec.iov_base = data;
  vec.iov_len = len;
  ret = kernel_recvmsg(slot->socket, &msg, &vec, 1, len, 0);
  if (ret <= 0) {
   if (ret && dtfs_signal_retryable(ret) && !fatal_signal_pending(current))
    continue;
   if (ret == -EAGAIN)
    return -ETIMEDOUT;
   return ret ? ret : -ECONNRESET;
  }
  atomic64_add(ret, &sbi->rpc_rx_bytes);
  data = (char *)data + ret;
  len -= ret;
 }
 if (!slot->bw_exempt && orig_len > sizeof(struct dtfs_response)) {
  atomic64_t *tat = (is_lo && !READ_ONCE(dtfs_host_link_mbps)) ?
                    &dtfs_pool.host_bw.lo_rx_tat_ns :
                    &dtfs_pool.host_bw.rx_tat_ns;
  dtfs_host_bw_pace(tat, &dtfs_pool.host_bw.rx_bytes, orig_len, false, is_lo,
                    slot->deadline);
 }
 return 0;
}
/* Caller owns a slot. Input and output share its preallocated bounded buffer. */
static int dtfs_exchange(struct dtfs_sb *sbi, struct dtfs_slot *slot,
 unsigned int op, u64 ino, u64 fh, u64 offset, u64 size, u32 flags,
 size_t payload_len, size_t *reply_len)
{
 struct dtfs_request req = {
  .magic = cpu_to_be32(DTFS_MAGIC), .version = cpu_to_be16(DTFS_VERSION),
  .opcode = cpu_to_be16(op), .ino = cpu_to_be64(ino), .fh = cpu_to_be64(fh),
  .offset = cpu_to_be64(offset), .size = cpu_to_be64(size),
  .flags = cpu_to_be32(flags), .payload_len = cpu_to_be32(payload_len),
 };
 struct dtfs_response rsp;
 u64 id = atomic64_inc_return(&sbi->request_id);
 u64 ex_t0 = ktime_get_ns();
 u32 error, len;
 bool tracked_inflight = false;
 int ret;
 slot->bw_exempt = dtfs_bw_exempt_op(op);
 slot->replied = false;
 if (op < DTFS_RPC_OP_MAX)
  atomic64_inc(&sbi->rpc_ops[op]);
 if (payload_len > dtfs_frame_max(sbi, op) ||
     (slot->pool && slot->pool->buf_bytes && payload_len > slot->pool->buf_bytes))
  return -E2BIG;
 if (!slot->bw_exempt) {
  ret = dtfs_inflight_acquire(sbi, payload_len, slot->deadline);
  if (ret)
   return ret;
  tracked_inflight = true;
 }
 /* v0.3 zero-socket in-kernel local transport path (`-o transport=local`). */
 if (sbi->transport_local) {
  struct dtfs_local_req lreq = {
   .opcode = (u16)op,
   .flags = flags,
   .ino = ino,
   .fh = fh,
   .offset = offset,
   .size = size,
   .in_buf = payload_len ? slot->buffer : NULL,
   .in_len = (u32)payload_len,
   .out_cap = slot->pool && slot->pool->buf_bytes ?
              min_t(u32, slot->pool->buf_bytes, DTFS_MAX_PAYLOAD) :
              DTFS_MAX_PAYLOAD,
   .out_buf = slot->buffer,
   .out_len = 0,
   .status = 0,
  };

  if (!sbi->local_ops || !sbi->local_sess) {
   if (tracked_inflight)
    dtfs_inflight_release(sbi, payload_len);
   return -ENOTCONN;
  }
  ret = sbi->local_ops->rpc_call(sbi->local_sess, &lreq);
  if (tracked_inflight)
   dtfs_inflight_release(sbi, payload_len);
  if (ret < 0)
   return ret;
  if (lreq.out_len > lreq.out_cap)
   return -EPROTO;
  *reply_len = lreq.out_len;
  slot->replied = true;
  if (!slot->pool || !slot->pool->is_data)
   dtfs_journal_note_ok(sbi);
  if (!lreq.status)
   dtfs_read_plane_ok(sbi);
  return lreq.status;
 }
 req.request_id = cpu_to_be64(id);
 ret = dtfs_send_msg(sbi, slot, &req, sizeof(req),
                     payload_len ? slot->buffer : NULL, payload_len);
 if (!ret) {
  if (skb_queue_empty_lockless(&slot->socket->sk->sk_receive_queue))
   atomic64_inc(&sbi->ev_recv_wait);
  else
   atomic64_inc(&sbi->ev_recv_ready);
  ret = dtfs_recv(sbi, slot, &rsp, sizeof(rsp));
 }
 if (ret)
  goto failed;
 len = be32_to_cpu(rsp.payload_len);
 error = be32_to_cpu(rsp.error);
 if (be32_to_cpu(rsp.magic) != DTFS_MAGIC || be16_to_cpu(rsp.version) != DTFS_VERSION ||
     be16_to_cpu(rsp.opcode) != op || be64_to_cpu(rsp.request_id) != id ||
     len > DTFS_MAX_PAYLOAD || error > MAX_ERRNO) {
  ret = -EPROTO;
  goto failed;
 }
 if (len) {
  if (skb_queue_empty_lockless(&slot->socket->sk->sk_receive_queue))
   atomic64_inc(&sbi->ev_payload_wait);
  else
   atomic64_inc(&sbi->ev_payload_ready);
  ret = dtfs_recv(sbi, slot, slot->buffer, len);
  if (ret)
   goto failed;
 }
 *reply_len = len;
 slot->replied = true;   /* a server-replied errno below is side-effect free */
 if (!slot->pool->is_data)
  dtfs_journal_note_ok(sbi);
 if (!error && slot->pool == dtfs_data_pool(sbi))
  dtfs_read_plane_ok(sbi);
 if (op != DTFS_AUTH && op != DTFS_CLAIM && op != DTFS_CAPS &&
     op != DTFS_ENDMOUNT && error != ESTALE)
  dtfs_slot_note_rpc(sbi, slot, ktime_get_ns() - ex_t0, payload_len + len);
 if(error == ESTALE){dtfs_disconnect(slot);dtfs_slot_backoff(slot);}
 if (tracked_inflight)
  dtfs_inflight_release(sbi, payload_len);
 return error ? -(int)error : 0;
failed:
 if (tracked_inflight)
  dtfs_inflight_release(sbi, payload_len);
 dtfs_disconnect(slot);
 if (dtfs_transport_retryable(ret))
  atomic64_inc(&sbi->ev_transport_errors);
 if(ret == -ERESTARTSYS || ret == -ERESTARTNOINTR || ret == -ERESTARTNOHAND)ret=-EINTR;
 return ret;
}
/* P0 (2026-11-18 wedge on 25.24): the epoch purge + page-cache sweep used
 * to run inline inside dtfs_claim(), i.e. potentially in ANY RPC caller --
 * the panic thread was dtfs_journal_work's reconnect.  (The wedge's direct
 * cause was the batch-loop cursor bug in dtfs_epoch_invalidate_pages; this
 * placement is the defense-in-depth layer that keeps truncate out of RPC
 * contexts entirely.)  Purge and sweep now run here, on a dedicated delayed
 * work item: the purge is one shot, the page sweep re-runs (bounded) until
 * writeback-tagged inodes drain, and each truncate takes the
 * mapping->invalidate_lock its mm/truncate.c contract requires. */
static void dtfs_epoch_sweep_work_fn(struct work_struct *work)
{
 struct delayed_work *dwork = to_delayed_work(work);
 struct dtfs_sb *sbi = container_of(dwork, struct dtfs_sb,
                                    epoch_sweep_work);
 u64 cur_epoch;

 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return;   /* teardown reaps the page cache itself */
 /* Monotonic < cur_epoch purge: handles multi-restart epoch jumps without
  * missing intermediate epochs. */
 cur_epoch = READ_ONCE(sbi->claim_epoch);
 {
  u64 purged = dtfs_rcache_purge_epoch(&dtfs_pool, cur_epoch) +
               dtfs_disk_purge_epoch(cur_epoch);

  if (purged)
   atomic64_add(purged, &sbi->ev_cache_epoch_purged);
 }
 /* G11 W2: staged bytes name the old generation's inos too; the server
  * restart wiped them and their ino numbers are reused.  Never upload them
  * into the new generation. */
 dtfs_stage_purge_all(sbi);
 if (dtfs_epoch_invalidate_pages(sbi)) {
  /* H23/M11: writeback pages remain; their clean pages are gone already.
   * Come back until the writeback drains, bounded per move. */
  if (time_before(jiffies, READ_ONCE(sbi->epoch_sweep_deadline)) &&
      !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting)) {
   atomic64_inc(&sbi->ev_epoch_sweep_retries);
   queue_delayed_work(system_unbound_wq, &sbi->epoch_sweep_work,
                      msecs_to_jiffies(1000));
   return;
  }
  atomic64_inc(&sbi->ev_epoch_sweep_giveup);
  pr_warn_ratelimited("dtfs: epoch sweep gave up with writeback pages still pending (mount_id=%llu)\n",
                      sbi->mount_id);
 }
 atomic64_inc(&sbi->ev_epoch_sweeps);
}

/* DTFS_CLAIM runs after AUTH and before the first data op on every new
 * connection; claims are per mount on the server and idempotent for the same
 * (uid, mount_id), so re-sending on reconnect is safe and restores ordering.
 * ENOSYS means the server predates claims: shared mounts continue, an
 * explicitly exclusive mount must fail instead of silently downgrading.
 * Non-sensitive holder context is only ever logged, never returned to the
 * caller: mount(2) reports the errno. */
/* Frozen DTF1 wire contract: unknown opcodes reply with -ENOSYS while keeping
 * the TCP connection alive for fallback paths (WIRE.md). */
static inline bool dtfs_op_unsupported(int ret)
{
 return ret == -ENOSYS;
}
static int dtfs_claim(struct dtfs_sb *sbi, struct dtfs_slot *slot)
{
 struct dtfs_claim_reply reply;
 u32 flags = sbi->claim_exclusive ? DTFS_CLAIM_EXCLUSIVE : 0;
 u64 epoch;
 u32 lease, granted;
 size_t len = 0;
 int ret;
 ret = dtfs_exchange(sbi, slot, DTFS_CLAIM, sbi->root_ino, 0, 0, 0, flags, 0, &len);
 if (dtfs_op_unsupported(ret)) {
  /* Protocol-level capability probe, not a syscall errno: the frozen wire
   * contract reserves ENOSYS for an unknown opcode on a healthy connection
   * (dtf1_proto.h / WIRE.md), which is how pre-claim servers answer.  Shared
   * mounts continue without claim enforcement; exclusive mounts refuse
   * rather than silently downgrading. */
  sbi->claim_unsupported = true;
  if (sbi->claim_exclusive) {
   pr_err("dtfs: server does not support DTFS_CLAIM; refusing exclusive mount of root %llu\n",
          sbi->root_ino);
   return -EOPNOTSUPP;
  }
  return 0;
 }
 if (ret == -EBUSY) {
  if (len == sizeof(reply)) {
   memcpy(&reply, slot->buffer, sizeof(reply));
   pr_warn("dtfs: claim busy root=%llu mount_id=%llu exclusive=%u holder_epoch=%llu holder_lease_secs=%u holder_flags=0x%x\n",
           sbi->root_ino, sbi->mount_id, flags ? 1U : 0U,
           be64_to_cpu(reply.epoch), be32_to_cpu(reply.lease_secs),
           be32_to_cpu(reply.granted_flags));
  } else {
   pr_warn("dtfs: claim busy root=%llu mount_id=%llu exclusive=%u\n",
           sbi->root_ino, sbi->mount_id, flags ? 1U : 0U);
  }
  /* A mount that already held the claim and is now refused has been fenced
   * (server restart + another client won, or the claim was reaped).  That is
   * deterministic, never a retryable capacity signal: fail the mount path
   * with ESTALE so writeback takes the hard-error branch. */
  if (sbi->claim_done) {
   pr_err("dtfs: mount_id=%llu fenced: claim for root %llu was reassigned\n",
          sbi->mount_id, sbi->root_ino);
   return -ESTALE;
  }
  return ret;
 }
 if (ret == -EINVAL && !sbi->claim_exclusive) {
  /* Servers whose claim registry only implements exclusive claims answer
   * EINVAL to the EXCLUSIVE=0 audit claim (WIRE.md): a shared mount simply
   * continues without claim enforcement; strict mode is a server policy. */
  sbi->claim_unsupported = true;
  return 0;
 }
 if (ret)
  return ret;
 if (len != sizeof(reply))
  return -EPROTO;
 memcpy(&reply, slot->buffer, sizeof(reply));
 epoch = be64_to_cpu(reply.epoch);
 lease = be32_to_cpu(reply.lease_secs);
 granted = be32_to_cpu(reply.granted_flags);
 if (!epoch || !lease || lease > 86400)
  return -EPROTO;
 if (sbi->claim_exclusive && !(granted & DTFS_CLAIM_GRANTED_EXCLUSIVE)) {
  pr_err("dtfs: server granted shared claim only for exclusive mount of root %llu\n",
         sbi->root_ino);
  return -EACCES;
 }
 if (!sbi->claim_done) {
  sbi->claim_done = true;
  sbi->claim_epoch = epoch;
  WRITE_ONCE(sbi->claim_epoch_jiffies, jiffies);
  sbi->claim_lease_secs = lease;
  sbi->claim_granted = granted;
 } else if (epoch != sbi->claim_epoch) {
  /* Server restart clears its in-memory claim table (accepted trade-off):
   * the first client to reconnect re-claims with a new epoch.  P0: the move
   * is serialised -- several slots reconnect concurrently after a restart
   * and exactly one may run the transition. */
  mutex_lock(&sbi->epoch_lock);
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting)) {
   /* P0 hardening: an in-flight reconnect's claim could otherwise run the
    * page sweep against a dying superblock.  Teardown reaps the page cache
    * itself; only record the new grant. */
   WRITE_ONCE(sbi->claim_epoch, epoch);
   WRITE_ONCE(sbi->claim_epoch_jiffies, jiffies);
   sbi->claim_lease_secs = lease;
   sbi->claim_granted = granted;
   mutex_unlock(&sbi->epoch_lock);
   return 0;
  }
  if (epoch == READ_ONCE(sbi->claim_epoch)) {
   /* Another slot moved the grant while we were connecting. */
   sbi->claim_lease_secs = lease;
   sbi->claim_granted = granted;
   mutex_unlock(&sbi->epoch_lock);
   return 0;
  }
  pr_info("dtfs: claim epoch moved %llu -> %llu for mount_id=%llu root=%llu\n",
          sbi->claim_epoch, epoch, sbi->mount_id, sbi->root_ino);
  /* Any epoch move may hide server-side state changes: stop eliding writes
   * recorded under the old epoch until fresh provenances are built.  Queued
   * ino-addressed SETATTRs are unsafe too: a restarted server allocates
   * inode numbers from the start again, so an old entry could land on an
   * unrelated new file.  Drop (and count) them instead of sending. */
  atomic64_inc(&sbi->dedup_epoch);
  dtfs_attr_sync_reset(sbi);
  atomic64_inc(&sbi->ev_epoch_moves);
  {
   u64 old_epoch = sbi->claim_epoch;

   /* M7: publish the new grant BEFORE any purge/sweep work so the H18/H20
    * guards stop admitting old-generation frames immediately.  The sweep
    * itself is handed to dtfs_epoch_sweep_work_fn: it calls
    * truncate_inode_pages, which must never run inside this connect/RPC
    * context (2026-11-18 soft-lockup wedge). */
   WRITE_ONCE(sbi->claim_epoch, epoch);
   WRITE_ONCE(sbi->claim_epoch_jiffies, jiffies);
   sbi->claim_lease_secs = lease;
   sbi->claim_granted = granted;
   if (!READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting)) {
    WRITE_ONCE(sbi->epoch_sweep_old, old_epoch);
    sbi->epoch_sweep_deadline = jiffies + msecs_to_jiffies(60000);
    if (mod_delayed_work(system_unbound_wq, &sbi->epoch_sweep_work, 0))
     atomic64_inc(&sbi->ev_epoch_sweep_collapsed);
   }
  }
  mutex_unlock(&sbi->epoch_lock);
 }
 return 0;
}
/* Opcode 34: capability negotiation.  The client advertises batching and no
 * data channel (DTF1-D is a server-ko feature); the reply is recorded for
 * observability.  ENOSYS or a short reply is tolerated (old servers); a
 * transport failure fails the connection like any other RPC. */
static int dtfs_caps(struct dtfs_sb *sbi, struct dtfs_slot *slot)
{
 struct dtfs_caps_request request = {
  .client_caps = cpu_to_be32(DTFS_CAP_BATCH | DTFS_CAP_META_BATCH |
                             DTFS_CAP_LOOKUP_OPEN | DTFS_CAP_CLONE |
                             DTFS_CAP_READDIR_COOKIE | DTFS_CAP_USAGE |
                             DTFS_CAP_MOUNT_PREFETCH | DTFS_CAP_JOURNAL_BIG |
                             /* W2 write-frame geometry: only a server that
                              * grants this bit may receive write frames
                              * above the legacy 1 MiB. */
                             DTFS_CAP_WRITE_FRAME_4M |
                             /* D01-C5: versioned digest GETATTR/SETXATTR
                              * frames; an old server never grants it and
                              * the digest store stays unversioned. */
                             DTFS_CAP_DIGEST_VER |
                             /* 0.1.5: WRITE/WRITE_BATCH mtime policy flags so
                              * delayed writeback never clobbers client mtime. */
                             DTFS_CAP_WRITE_MTIME |
                             /* G11/H28: the local metadata journal now
                              * negotiates its capability explicitly; v2 is
                              * the send-time generation fence every journal
                              * frame relies on.  Old servers ignore bits
                              * they do not grant. */
                             DTFS_CAP_LOCAL_META | DTFS_CAP_JOURNAL_V2 |
                             DTFS_CAP_LOOKUP_BATCH | DTFS_CAP_SNAPSHOT |
                             DTFS_CAP_META_UNLINK | DTFS_CAP_QOS_POLICY |
                             DTFS_CAP_DIST_LOCK | DTFS_CAP_FALLOCATE |
                             DTFS_CAP_PREFIX_ACL),
  .data_min = 0,
  .data_max = 0,
  .reserved = 0,
 };
 struct dtfs_caps_reply reply;
 size_t len = 0;
 int ret;
 memcpy(slot->buffer, &request, sizeof(request));
 ret = dtfs_exchange(sbi, slot, DTFS_CAPS, 0, 0, 0, 0, 0, sizeof(request), &len);
 if (dtfs_op_unsupported(ret)) {
  /* Capability probe on an old server: unknown opcode -> ENOSYS with the
   * connection kept usable (WIRE.md).  Not an error: no caps granted, so
   * every optional path (READ_BATCH/WRITE_BATCH/META_BATCH) stays on its
   * per-op fallback.  Real transport/decoding failures are propagated by
   * the `if (ret)` below. */
  sbi->caps_done = true;
  return 0;
 }
 if (ret)
  return ret;
 if (len != sizeof(reply)) {
  sbi->caps_done = true;
  return 0;
 }
 memcpy(&reply, slot->buffer, sizeof(reply));
 sbi->caps_granted = be32_to_cpu(reply.granted_caps);
 sbi->caps_data_proto = be32_to_cpu(reply.data_proto);
 sbi->meta_batch_ok = !!(sbi->caps_granted & DTFS_CAP_META_BATCH) &&
                      !sbi->meta_batch_off;
 /* Coordinated capability: only a server that granted JOURNAL_BIG accepts
  * frames beyond the legacy 64 records. */
 sbi->journal_big_ok = !!(sbi->caps_granted & DTFS_CAP_JOURNAL_BIG);
 sbi->caps_done = true;
 return 0;
}
/* Opcode 34 on the v0.2 split data-plane channel (dtfs-clientd): negotiates
 * batch, 4 MiB write frames, write mtime policy, stateless data (fh=0), and
 * DATA_BARRIER(46).  Result is stored independently in sbi->data_caps. */
static int dtfs_caps_data(struct dtfs_sb *sbi, struct dtfs_slot *slot)
{
 struct dtfs_caps_request request = {
  .client_caps = cpu_to_be32(DTFS_CAP_BATCH |
                             DTFS_CAP_WRITE_FRAME_4M |
                             DTFS_CAP_WRITE_MTIME |
                             DTFS_CAP_STATELESS_DATA |
                             DTFS_CAP_DATA_BARRIER |
                             DTFS_CAP_DATA_BARRIER_SIZE |
                             DTFS_CAP_WRITE_FRESH),
  .data_min = 0,
  .data_max = 0,
  .reserved = 0,
 };
 struct dtfs_caps_reply reply;
 size_t len = 0;
 int ret;

 memcpy(slot->buffer, &request, sizeof(request));
 ret = dtfs_exchange(sbi, slot, DTFS_CAPS, 0, 0, 0, 0, 0, sizeof(request), &len);
 if (dtfs_op_unsupported(ret)) {
  WRITE_ONCE(sbi->data_caps, 0);
  WRITE_ONCE(sbi->data_caps_done, true);
  return 0;
 }
 if (ret)
  return ret;
 if (len != sizeof(reply)) {
  WRITE_ONCE(sbi->data_caps, 0);
  WRITE_ONCE(sbi->data_caps_done, true);
  return 0;
 }
 memcpy(&reply, slot->buffer, sizeof(reply));
 WRITE_ONCE(sbi->data_caps, be32_to_cpu(reply.granted_caps));
 WRITE_ONCE(sbi->data_caps_done, true);
 return 0;
}
static int dtfs_connect(struct dtfs_sb *sbi, struct dtfs_slot *slot)
{
 struct dtfs_slot_pool *pool = slot->pool;
 size_t len = 0;
 int ret;
 if (sbi->transport_local)
  return sbi->local_sess ? 0 : -ENOTCONN;
 if (slot->socket)
  return 0;
 /* Exponential reconnect backoff (50 ms .. 2 s), slept interruptibly and
  * bounded by the request deadline: a flapping server must not turn every
  * RPC into an immediate connect storm.  For a surplus slot whose sibling
  * slots are already connected, never hold a permit asleep in backoff --
  * return -EBUSY immediately so dtfs_begin_op_pool() multiplexes onto a live slot. */
 if (time_before(jiffies, slot->retry_at)) {
  long wait = slot->retry_at - jiffies;
  if (slot > &pool->slots[0] && dtfs_has_live_slot(pool))
   return -EBUSY;
  if (time_after_eq(jiffies, slot->deadline) ||
      time_after(jiffies + wait, slot->deadline))
   return -ETIMEDOUT;
  schedule_timeout_interruptible(wait);
  if (signal_pending(current))
   return -ERESTARTSYS;
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
 }
 if (slot >= &pool->slots[max_t(unsigned int, pool->min_slots, 1U)]) {
  if (!slot->charged) {
   u64 cost = dtfs_pool_surplus_slot_cost(sbi, pool);

   ret = dtfs_reserve(sbi, cost);
   if (ret) {
    dtfs_reclaim_clean(sbi->sb, false);
    ret = dtfs_reserve(sbi, cost);
   }
   if (ret)
    return -ENOBUFS;
   slot->charged = true;
  }
  if (!slot->buffer) {
   slot->buffer = kvzalloc(pool->buf_bytes, GFP_NOFS | __GFP_NORETRY);
   if (!slot->buffer) {
    dtfs_unreserve(sbi, dtfs_pool_surplus_slot_cost(sbi, pool));
    slot->charged = false;
    return -ENOBUFS;
   }
  }
 }
 ret = sock_create_kern(&init_net, AF_INET, SOCK_STREAM, IPPROTO_TCP, &slot->socket);
 if (ret) {
  if (slot >= &pool->slots[max_t(unsigned int, pool->min_slots, 1U)])
   dtfs_surplus_slot_release_locked(sbi, slot);
  return ret;
 }
 slot->socket->sk->sk_allocation = GFP_NOFS | __GFP_NORETRY;
 slot->socket->sk->sk_sndbuf = sbi->sock_buf_bytes;
 slot->socket->sk->sk_rcvbuf = sbi->sock_buf_bytes;
 slot->socket->sk->sk_userlocks |= SOCK_SNDBUF_LOCK | SOCK_RCVBUF_LOCK;
 slot->socket->sk->sk_rcvtimeo = DTFS_TIMEOUT;
 if (time_after_eq(jiffies, slot->deadline)) { ret=-ETIMEDOUT; goto failed; }
 slot->socket->sk->sk_sndtimeo = max_t(long, 1, slot->deadline-jiffies);
 /* G11 W7 (thaw recovery): a blocking kernel_connect is bounded only by
  * the TCP SYN retransmission timeout (~2 minutes), so one black-holed
  * connect pinned the slot permit (and the staging drain worker) far past
  * its request deadline -- after a long freeze every reconnect attempt
  * could hold a permit for minutes and the lane never recovered.  Connect
  * non-blocking and wait for the handshake against the request deadline. */
 ret = kernel_connect(slot->socket, (struct sockaddr *)&pool->address,
                      sizeof(pool->address), O_NONBLOCK);
 if (ret == -EINPROGRESS) {
  struct sock *sk = slot->socket->sk;

  for (;;) {
   long left;

   if (READ_ONCE(sk->sk_state) == TCP_ESTABLISHED) {
    ret = 0;
    break;
   }
   if (READ_ONCE(sk->sk_err)) {
    ret = -READ_ONCE(sk->sk_err);
    break;
   }
   if (READ_ONCE(sbi->stopping)) {
    ret = -ESHUTDOWN;
    break;
   }
   if (time_after_eq(jiffies, slot->deadline)) {
    ret = -ETIMEDOUT;
    break;
   }
   left = slot->deadline - jiffies;
   wait_event_interruptible_timeout(*sk_sleep(sk),
        READ_ONCE(sk->sk_state) == TCP_ESTABLISHED ||
        READ_ONCE(sk->sk_err) || READ_ONCE(sbi->stopping),
        min_t(long, left, msecs_to_jiffies(100)));
   if (signal_pending(current)) {
    ret = -ERESTARTSYS;
    break;
   }
  }
 }
 if (ret)
  goto failed;
 {
  int one = 1;
  sock_setsockopt(slot->socket, IPPROTO_TCP, TCP_NODELAY,
                  KERNEL_SOCKPTR(&one), sizeof(one));
 }
 memcpy(slot->buffer, sbi->token, sbi->token_len);
 {
  /* Restored 2026-11-18 (7549f81d3 was dropped by a file-face replay; ledger
   * F/H18 batch): hand the mount owner's pidns inum and tgid to the server so
   * operators can tell a pod-internal dtfs-csi mount from a host mount.
   * L3: the identity is captured once in dtfs_fill_super, NOT taken from the
   * connecting task.  A reconnect routinely runs in a kworker context
   * (writeback drain, journal/lease work), and passing current's identity
   * there overwrote the server's recorded owner with init pidns + kernel
   * pid.  Direct assignments (no ternary) keep the static gate clean. */
  ret = dtfs_exchange(sbi, slot, DTFS_AUTH, sbi->mount_id, 0,
                      sbi->owner_pidns, sbi->owner_uid, sbi->owner_pid,
                      sbi->token_len, &len);
 }
 memzero_explicit(slot->buffer, sbi->token_len);
 if (pool->is_data) {
  if (!ret && len != sizeof(struct dtfs_stat) && len != 0)
   ret = -EPROTO;
  if (!ret)
   ret = dtfs_caps_data(sbi, slot);
 } else {
  if (!ret && len != sizeof(struct dtfs_stat))
   ret = -EPROTO;
  if (!ret)
   ret = dtfs_claim(sbi, slot);
  if (!ret)
   ret = dtfs_caps(sbi, slot);
 }
 if (!ret) {
  slot->failures = 0;
  slot->retry_at = 0;
  return 0;
 }
failed:
 dtfs_surplus_slot_release_locked(sbi, slot);
 if(ret == -ERESTARTSYS || ret == -ERESTARTNOINTR || ret == -ERESTARTNOHAND)ret=-EINTR;
 if (ret != -EINTR && ret != -ESHUTDOWN)
  dtfs_slot_backoff(slot);
 return ret;
}
static struct dtfs_slot *dtfs_begin_op_pool(struct super_block *sb,
                                            struct dtfs_slot_pool *pool,
                                            unsigned int op,
                                            unsigned long deadline)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 enum dtfs_rpc_prio prio = dtfs_opcode_prio(op);
 bool fallback_connected = false;
 int last_err = -ETIMEDOUT;

 /* Umount caps every data-path RPC deadline: a dead server must not keep a
  * worker run (and therefore cancel_work_sync) in D state for 30s apiece.
  * DTFS_DATA_BARRIER supplies its own umount drain deadline so clientd has
  * time to flush buffered packs to BOS before ENDMOUNT. */
 if (READ_ONCE(sbi->umounting) && op != DTFS_DATA_BARRIER &&
     time_after(deadline, jiffies + 5 * HZ))
  deadline = jiffies + 5 * HZ;

 for (;;) {
  struct dtfs_slot *slot;
  bool was_connected, is_surplus;
  int ret;

  if (READ_ONCE(sbi->stopping))
   return ERR_PTR(-ESHUTDOWN);
  if (fatal_signal_pending(current))
   return ERR_PTR(-ERESTARTSYS);
  if (time_after_eq(jiffies, deadline)) {
   if (last_err == -EAGAIN || last_err == -ETIMEDOUT)
    WRITE_ONCE(sbi->stage.admit_stall_at, jiffies);
   return ERR_PTR(last_err == -EAGAIN ? -ETIMEDOUT : last_err);
  }

  slot = dtfs_slot_get_ext(sbi, pool, prio, deadline, fallback_connected);
  if (IS_ERR(slot)) {
   ret = PTR_ERR(slot);
   if (ret == -EAGAIN &&
       !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting) &&
       !fatal_signal_pending(current) && time_before(jiffies, deadline)) {
    last_err = -EAGAIN;
    schedule_timeout_interruptible(1);
    continue;
   }
   /* A4-C2: -EAGAIN (every slot mutex pinned) and -ETIMEDOUT (the wait for
    * a free permit ran to its whole deadline without admission) both mean
    * this request could not even be admitted -- the frozen-peer shape in
    * which nothing ever enters the in-flight accounting.  Stamp the moment
    * so the staging demotion trigger can arm from this evidence too
    * (dtfs_stage_stall_demote). */
   if (ret == -EAGAIN || ret == -ETIMEDOUT)
    WRITE_ONCE(sbi->stage.admit_stall_at, jiffies);
   return slot;
  }
  was_connected = READ_ONCE(slot->socket) != NULL;
  is_surplus = slot > &pool->slots[0];
  ret = dtfs_connect(sbi, slot);
  if (!ret)
   return slot;
  dtfs_slot_put(sbi, slot);
  last_err = ret;
  /* If an unconnected slot's initial handshake was rejected by server
   * conn_limit (-ECONNRESET/-EPIPE/-ETIMEDOUT) or local cap (-ENOBUFS) while
   * sibling slots on this mount are already connected, abort surplus probing
   * (if surplus) and multiplex onto an existing connected slot cleanly. */
  if (!was_connected &&
      (ret == -ECONNRESET || ret == -EPIPE || ret == -ENOBUFS ||
       ret == -EBUSY || ret == -ETIMEDOUT)) {
   if (is_surplus)
    dtfs_slot_scale_abort_probe(sbi, pool);
   if (!READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting) &&
       !fatal_signal_pending(current) && time_before(jiffies, deadline) &&
       dtfs_has_live_slot(pool)) {
    fallback_connected = true;
    cond_resched();
    continue;
   }
  }
  return ERR_PTR(ret);
 }
}
static struct dtfs_slot *dtfs_begin_op(struct super_block *sb, unsigned int op,
                                       unsigned long deadline)
{
 return dtfs_begin_op_pool(sb, &DTFS_SB(sb)->ctrl_pool, op, deadline);
}
static __maybe_unused struct dtfs_slot *dtfs_begin_until(struct super_block *sb, unsigned long deadline)
{
 return dtfs_begin_op(sb, DTFS_GETATTR, deadline);
}
static struct dtfs_slot *dtfs_begin(struct super_block *sb)
{
 return dtfs_begin_op(sb, DTFS_GETATTR, jiffies + DTFS_TIMEOUT);
}
/* One aggregate GCRA clock per mount and direction; no per-connection
 * multiplication.  A request inside the burst allowance is admitted without
 * sleeping; rate=0 is an internal pause signal, never an I/O error (C4), and
 * U64_MAX means unlimited.
 *
 * Contract (recoverability): every wait is bounded by the operation deadline
 * (DTFS_TIMEOUT from entry) and by unmount/signals.  A pause or a saturated
 * TAT returns -EAGAIN, which callers treat as internal backpressure (retry /
 * redirty), so no VFS path can hang forever on rate=0.  The rate is re-read
 * on every iteration, so `mount -o remount,read_bps=...,write_bps=...` wakes
 * waiters within one poll interval.
 *
 * D3: a finite write_bps is split between lanes -- writeback gets
 * wb_rate_share_pct of it (own TAT, so foreground saturation cannot starve
 * the drain) and foreground writes the rest.  With the default U64_MAX both
 * lanes stay unlimited and behavior is unchanged. */
static int dtfs_rate(struct dtfs_sb *sbi, bool write, size_t bytes,
                     unsigned long *deadline, bool wb_lane)
{
 struct mutex *lock = write ? &sbi->write_rate_lock : &sbi->read_rate_lock;
 u64 *tat = write ? (wb_lane ? &sbi->wb_tat_ns : &sbi->write_tat_ns)
                  : &sbi->read_tat_ns;
 unsigned long limit = jiffies + DTFS_TIMEOUT;
 u64 rate, burst_ns, duration, now, delay, remain_ms;
 ktime_t expires;
 int ret;
 *deadline = limit;
 if (!bytes)
  return 0;
 /* Write-lane frames may ride the negotiated geometry; the read lane keeps
  * its historical bound. */
 if (bytes > (write ? DTFS_WRITE_FRAME_MAX : (size_t)DTFS_MAX_PAYLOAD))
  return -E2BIG;
 for (;;) {
  if (write) {
   rate = READ_ONCE(sbi->write_bps);
   if (rate && rate != U64_MAX) {
    u64 share = min_t(uint, READ_ONCE(dtfs_wb_rate_share_pct), 100U);

    if (wb_lane)
     rate = div64_u64(rate, 100) * share;
    else
     rate = div64_u64(rate, 100) * (100 - share);
    if (!rate)
     rate = 1;
   }
  } else {
   rate = READ_ONCE(sbi->read_bps);
  }
  if (rate == U64_MAX) {
   *deadline = jiffies + DTFS_TIMEOUT;
   return 0;
  }
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  if (time_after_eq(jiffies, limit))
   return -EAGAIN;
  if (!rate) {
   /* Pause: poll (so a remount rate change is picked up) until the
    * operation deadline, then report internal backpressure. */
   schedule_timeout_interruptible(msecs_to_jiffies(100));
   continue;
  }
  duration = div64_u64((u64)bytes * 8 * NSEC_PER_SEC, rate);
  if (!duration)
   duration = 1;
  /* burst = max(4 KiB, rate x 50 us / 8), expressed as time. */
  burst_ns = max_t(u64, 50ULL * NSEC_PER_USEC,
                   div64_u64((u64)PAGE_SIZE * 8 * NSEC_PER_SEC, rate));
  ret = mutex_lock_interruptible(lock);
  if (ret)
   return ret;
  now = ktime_get_ns();
  if (*tat < now)
   *tat = now;
  if (*tat - now > burst_ns) {
   delay = *tat - burst_ns - now;
   mutex_unlock(lock);
   if (time_after_eq(jiffies, limit))
    continue;
   remain_ms = jiffies_to_msecs(limit - jiffies);
   delay = min_t(u64, delay, (u64)remain_ms * NSEC_PER_MSEC);
   delay = min_t(u64, delay, NSEC_PER_SEC);
   if (!delay)
    continue;
   expires = ns_to_ktime(now + delay);
   set_current_state(TASK_INTERRUPTIBLE);
   schedule_hrtimeout(&expires, HRTIMER_MODE_ABS);
   __set_current_state(TASK_RUNNING);
   continue;
  }
  *tat += duration;
  mutex_unlock(lock);
  *deadline = jiffies + DTFS_TIMEOUT;
  return 0;
 }
}
/* Transient capacity/transport/signal signals keep the data dirty for the
 * next attempt (C4/C11: never a page error).  Deterministic failures
 * (ESTALE after reopen, ENOSPC, EPROTO, EIO) are reported through
 * mapping_set_error.  ERESTARTSYS/ESHUTDOWN belong here: a pending signal or
 * an in-progress unmount must not poison the page cache.  EMFILE belongs
 * here too: it is the server's handle-index capacity signal (G14), and a
 * long build that saturates the index must keep its data dirty and retry,
 * never inherit a sticky mapping error that turns a capacity episode into a
 * fatal fsync. */
static bool dtfs_wb_retryable(int ret)
{
 return ret == -EAGAIN || ret == -EBUSY || ret == -ETIMEDOUT ||
        ret == -ECONNRESET || ret == -EPIPE || ret == -ENOTCONN ||
        ret == -ECONNREFUSED ||
        ret == -EINTR || ret == -ERESTARTSYS || ret == -ESHUTDOWN ||
        ret == -EMFILE;
}
/* Synchronous barrier helper: retry transient writeback failures with a
 * short backoff until the RPC deadline, then surface the retryable errno
 * itself (EBUSY/ETIMEDOUT), never a fabricated EIO.  D3 bounded fallback:
 * while the node drain is STALLED the retry is additionally bounded by
 * drain_sync_fail_ms (default 5 s), so fsync reports a retryable EBUSY
 * instead of sleeping out the 120 s pressure deadline behind a drain that
 * is making no progress.  The umount barrier has its own D4 bound and is
 * untouched. */
static int dtfs_writeback_sync(struct inode *inode, loff_t start, loff_t end)
{
 struct address_space *mapping = inode->i_mapping;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 unsigned long deadline = dtfs_pressure_deadline();
 unsigned long stall_deadline =
  jiffies + msecs_to_jiffies(clamp_t(unsigned int,
                                     READ_ONCE(dtfs_drain_sync_fail_ms),
                                     100U, 60000U));
 unsigned long op_start = jiffies;
 bool waited = false;
 int ret;
 for (;;) {
  /* G11 W2: staged bytes predate the dirty pages this barrier will send;
   * drain them first every round (a concurrent staging flush may have
   * published a batch after the caller's first pass). */
  ret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
  if (!ret)
   ret = filemap_write_and_wait_range(mapping, start, end);
  if (!ret && !mapping_tagged(mapping, PAGECACHE_TAG_DIRTY) &&
      !dtfs_stage_inode_active(inode)) {
   if (waited)
    dtfs_pressure_note_wait(sbi, op_start);
   return 0;
  }
  if (!ret)
   ret = -EBUSY; /* redirtied by a failed background frame */
  if (!dtfs_wb_retryable(ret))
   return ret;
  if (dtfs_journal_tripped_err(sbi))
   return ret;
  if (time_after_eq(jiffies, deadline) || signal_pending(current) ||
      ((dtfs_drain_stalled(sbi) || dtfs_stage_persist_stall(sbi)) &&
       time_after_eq(jiffies, stall_deadline))) {
   dtfs_pressure_report(sbi, DTFS_PRESSURE_FSYNC,
                        jiffies_to_msecs(jiffies - op_start), 0);
   if (waited)
    dtfs_pressure_note_wait(sbi, op_start);
   return ret;
  }
  waited = true;
  dtfs_pressure_maybe_report(sbi, DTFS_PRESSURE_FSYNC, op_start, 0);
  /* Progress wait: budget releases wake us; the short timeout bounds an
   * idle round.  Interruptible, so a stuck barrier stays killable. */
  wait_event_interruptible_timeout(dtfs_pool.budget_wait, false,
                                   msecs_to_jiffies(20));
 }
}
/* Operations whose resend after a lost reply is side-effect free: data and
 * metadata fetches, idempotent barriers and handle operations.  Namespace
 * mutations (CREATE/MKDIR/UNLINK/RMDIR/RENAME/LINK/SYMLINK/MKNOD/TMPFILE/
 * CREATE_OPEN/CLONE/FALLOC, xattr writes) are deliberately absent: the
 * server does not dedupe request ids, so a resent mutation whose reply was
 * lost could double-apply (or return EEXIST for work that already
 * happened).  Exclusive mounts do their metadata locally through the
 * journal (which has its own retry); a shared mount keeps today's
 * fail-once behavior for those ops. */
static bool dtfs_rpc_transport_retry_safe(unsigned int op)
{
 switch (op) {
 case DTFS_GETATTR:
 case DTFS_LOOKUP:
 case DTFS_READDIR:
 case DTFS_READDIR_COOKIE:
 case DTFS_LOOKUP_BATCH:
 case DTFS_READLINK:
 case DTFS_OPEN:
 case DTFS_LOOKUP_OPEN:
 case DTFS_CLOSE:
 case DTFS_READ:
 case DTFS_FSYNC:
 case DTFS_STATFS:
 case DTFS_XATTR_GET:
 case DTFS_XATTR_LIST:
 case DTFS_LSEEK:
 case DTFS_HEARTBEAT:
 case DTFS_DATA_BARRIER:
  return true;
 default:
  return false;
 }
}
/* A11 repair-route (peer ruling 2026-11-21 ②): on an exclusive mount whose
 * server has no journal/local-metadata capability, namespace mutations run
 * as plain RPCs with no local retry lane, so one server-replied EBUSY
 * (admission pressure) or ETIMEDOUT (lane timeout) fails an operation the
 * server never applied.  A single bounded resend is safe there because the
 * reply proves the op was refused, not applied -- EEXIST reconciliation is
 * structurally unnecessary.  Socket-level failures keep fail-once (a lost
 * reply may have applied), and shared mounts keep fail-once (another writer
 * may race the name).  The slot records whether the exchange ended with a
 * valid server reply (slot->replied); dtfs_rpc reads it right after the
 * exchange and resets it before each attempt. */
static bool dtfs_rpc_server_refusal_resend_safe(struct dtfs_sb *sbi,
                                                unsigned int op)
{
 switch (op) {
 case DTFS_CREATE:
 case DTFS_MKDIR:
 case DTFS_UNLINK:
 case DTFS_RMDIR:
 case DTFS_RENAME:
 case DTFS_LINK:
 case DTFS_SYMLINK:
 case DTFS_MKNOD:
 case DTFS_TMPFILE:
 case DTFS_CREATE_OPEN:
 case DTFS_CLONE:
 case DTFS_FALLOC:
 case DTFS_SETATTR:
 case DTFS_XATTR_SET:
 case DTFS_XATTR_REMOVE:
  break;
 default:
  return false;
 }
 return dtfs_is_single_writer(sbi) && !dtfs_journal_ok(sbi);
}
static int dtfs_rpc(struct super_block *sb, unsigned int op, u64 ino, u64 fh,
 u64 offset, u64 size, u32 flags, const void *payload, size_t payload_len,
 void *reply, size_t capacity, size_t *reply_len)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 unsigned long deadline = jiffies + DTFS_TIMEOUT;
 bool may_retry = dtfs_rpc_transport_retry_safe(op);
 bool refusal_resend_ok = dtfs_rpc_server_refusal_resend_safe(sbi, op);
 bool refusal_resend_used = false;
 unsigned int attempt = 0, max_attempts = max_t(unsigned int, 4U, sbi->slots_count + 2U);
 struct dtfs_slot *slot;
 size_t len = 0;
 int ret;
 if (payload_len > dtfs_frame_max(sbi, op) ||
     (sbi->ctrl_pool.buf_bytes && payload_len > sbi->ctrl_pool.buf_bytes))
  return -E2BIG;
 if (!dtfs_bw_exempt_op(op) && op != DTFS_READ && op != DTFS_WRITE &&
     op != DTFS_READ_BATCH && op != DTFS_WRITE_BATCH) {
  ret = dtfs_qos_pace_meta(sbi, deadline);
  if (ret)
   return ret;
 }
 for (;;) {
  bool replied = false;

  len = 0;
  slot = dtfs_begin_op(sb, op, deadline);
  if (IS_ERR(slot)) {
   ret = PTR_ERR(slot);
  } else {
   if (payload_len)
    memcpy(slot->buffer, payload, payload_len);
   slot->replied = false;
   ret = dtfs_exchange(sbi, slot, op, ino, fh, offset, size, flags,
                       payload_len, &len);
   replied = slot->replied;
   if (!ret && len > capacity)
    ret = -EPROTO;
   if (!ret && len && reply)
    memcpy(reply, slot->buffer, len);
   dtfs_slot_put(sbi, slot);
  }
  if (!ret)
   break;
  /* One bounded resend after a server-replied refusal (see
   * dtfs_rpc_server_refusal_resend_safe): the reply proves the mutation was
   * not applied, so the retry cannot double-apply. */
  if (replied && refusal_resend_ok && !refusal_resend_used &&
      (ret == -EBUSY || ret == -ETIMEDOUT) &&
      time_before(jiffies, deadline)) {
   refusal_resend_used = true;
   atomic64_inc(&sbi->ev_server_refusal_resends);
   continue;
  }
  /* A transport failure already dropped the socket; reconnect and resend
   * while the request budget allows (bounded by slots_count + 2 so a pool of
   * idle-closed sockets never exhausts retries before reconnecting). */
  if (!may_retry || !(dtfs_transport_retryable(ret) || ret == -EAGAIN) ||
      ++attempt >= max_attempts || time_after_eq(jiffies, deadline))
   break;
  atomic64_inc(&sbi->ev_reconnect_retries);
 }
 if (reply_len)
  *reply_len = len;
 return ret;
}
static int dtfs_empty(struct inode *inode, unsigned int op, u64 fh)
{
 return dtfs_rpc(inode->i_sb, op, inode->i_ino, fh, 0, 0, 0, NULL, 0, NULL, 0, NULL);
}

/* v0.3 live QoS policy pull from server via DTFS_QOS_POLICY(47). */
static void dtfs_qos_sync_from_server(struct dtfs_sb *sbi)
{
 struct dtfs_qos_policy_wire wire;
 size_t rlen = 0;
 int ret;

 if (!sbi || !sbi->sb || !sbi->caps_done ||
     !(sbi->caps_granted & DTFS_CAP_QOS_POLICY))
  return;
 memset(&wire, 0, sizeof(wire));
 ret = dtfs_rpc(sbi->sb, DTFS_QOS_POLICY, sbi->root_ino, 0, 0, 0,
                DTFS_QOS_FLAG_GET, &wire, sizeof(wire),
                &wire, sizeof(wire), &rlen);
 if (ret || rlen != sizeof(wire))
  return;
 if (be64_to_cpu(wire.read_iops)) {
  u64 cur = READ_ONCE(sbi->read_iops), srv = be64_to_cpu(wire.read_iops);
  WRITE_ONCE(sbi->read_iops, cur ? min(cur, srv) : srv);
 }
 if (be64_to_cpu(wire.write_iops)) {
  u64 cur = READ_ONCE(sbi->write_iops), srv = be64_to_cpu(wire.write_iops);
  WRITE_ONCE(sbi->write_iops, cur ? min(cur, srv) : srv);
 }
 if (be64_to_cpu(wire.meta_iops)) {
  u64 cur = READ_ONCE(sbi->meta_iops), srv = be64_to_cpu(wire.meta_iops);
  WRITE_ONCE(sbi->meta_iops, cur ? min(cur, srv) : srv);
 }
 if (be64_to_cpu(wire.read_bytes_per_sec)) {
  u64 cur = READ_ONCE(sbi->read_bytes_per_sec), srv = be64_to_cpu(wire.read_bytes_per_sec);
  WRITE_ONCE(sbi->read_bytes_per_sec, cur ? min(cur, srv) : srv);
 }
 if (be64_to_cpu(wire.write_bytes_per_sec)) {
  u64 cur = READ_ONCE(sbi->write_bytes_per_sec), srv = be64_to_cpu(wire.write_bytes_per_sec);
  WRITE_ONCE(sbi->write_bytes_per_sec, cur ? min(cur, srv) : srv);
 }
 if (be64_to_cpu(wire.quota_bytes)) {
  u64 cur = READ_ONCE(sbi->quota_bytes), srv = be64_to_cpu(wire.quota_bytes);
  WRITE_ONCE(sbi->quota_bytes, cur ? min(cur, srv) : srv);
 }
 if (be64_to_cpu(wire.quota_inodes)) {
  u64 cur = READ_ONCE(sbi->quota_inodes), srv = be64_to_cpu(wire.quota_inodes);
  WRITE_ONCE(sbi->quota_inodes, cur ? min(cur, srv) : srv);
 }
 if (be32_to_cpu(wire.max_handles)) {
  u32 cur = READ_ONCE(sbi->max_open_files), srv = be32_to_cpu(wire.max_handles);
  WRITE_ONCE(sbi->max_open_files, cur ? min(cur, srv) : srv);
 }
 dtfs_gcra_reinit(sbi);
}

/* v0.3 live prefix ACL policy pull from server via DTFS_ACL_POLICY(50). */
static void dtfs_acl_sync_from_server(struct dtfs_sb *sbi)
{
 struct dtfs_acl_policy_hdr hdr;
 struct dtfs_acl_rule_pod *rules = NULL;
 u8 *buf;
 size_t rlen = 0, at;
 u32 count, i;
 int ret;

 if (!sbi || !sbi->sb || !sbi->caps_done ||
     !(sbi->caps_granted & DTFS_CAP_PREFIX_ACL))
  return;
 buf = kvmalloc(DTFS_MAX_PAYLOAD, GFP_KERNEL | __GFP_NOWARN);
 if (!buf)
  return;
 memset(&hdr, 0, sizeof(hdr));
 ret = dtfs_rpc(sbi->sb, DTFS_ACL_POLICY, sbi->root_ino, 0, 0, 0,
                DTFS_ACL_FLAG_GET, &hdr, sizeof(hdr),
                buf, DTFS_MAX_PAYLOAD, &rlen);
 if (ret || rlen < sizeof(hdr)) {
  kvfree(buf);
  return;
 }
 memcpy(&hdr, buf, sizeof(hdr));
 count = be32_to_cpu(hdr.rule_count);
 if (count > DTFS_ACL_MAX_RULES) {
  kvfree(buf);
  return;
 }
 if (count) {
  rules = kvcalloc(count, sizeof(*rules), GFP_KERNEL);
  if (!rules) {
   kvfree(buf);
   return;
  }
 }
 at = sizeof(hdr);
 for (i = 0; i < count; i++) {
  struct dtfs_acl_rule_wire rw;
  u32 plen;

  if (at + sizeof(rw) > rlen) {
   kvfree(rules);
   kvfree(buf);
   return;
  }
  memcpy(&rw, buf + at, sizeof(rw));
  at += sizeof(rw);
  plen = be32_to_cpu(rw.prefix_len);
  if (plen >= DTFS_ACL_PREFIX_MAX || at + plen > rlen) {
   kvfree(rules);
   kvfree(buf);
   return;
  }
  rules[i].uid = be32_to_cpu(rw.uid);
  rules[i].gid = be32_to_cpu(rw.gid);
  rules[i].perm_mask = be32_to_cpu(rw.perm_mask);
  rules[i].priority = be32_to_cpu(rw.priority);
  rules[i].effect = be32_to_cpu(rw.effect);
  rules[i].prefix_len = (u16)plen;
  memcpy(rules[i].prefix, buf + at, plen);
  rules[i].prefix[plen] = '\0';
  at += plen;
 }
 (void)dtfs_acl_replace_table(sbi, be32_to_cpu(hdr.mode),
                              be32_to_cpu(hdr.default_effect),
                              rules, count);
 kvfree(rules);
 kvfree(buf);
}

/* v0.3 direct in-kernel coherence callback from dtfs_srv_local.ko. */
static void dtfs_local_coherence_cb(void *ctx,
                                    const struct dtfs_local_coherence_ev *ev)
{
 struct dtfs_sb *sbi = ctx;
 unsigned long flags;

 if (!sbi || !ev || READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return;
 spin_lock_irqsave(&sbi->local_coh_lock, flags);
 if (ev->kind == DTFS_LOCAL_EV_FULL_RESYNC) {
  sbi->local_coh_full = true;
 } else if (ev->kind == DTFS_LOCAL_EV_POLICY_CHANGED) {
  sbi->local_coh_policy = true;
 } else {
  if (ev->ino && sbi->local_coh_count < ARRAY_SIZE(sbi->local_coh_inos))
   sbi->local_coh_inos[sbi->local_coh_count++] = ev->ino;
  else if (ev->ino)
   sbi->local_coh_full = true;
  if (ev->parent_ino && ev->parent_ino != ev->ino &&
      sbi->local_coh_count < ARRAY_SIZE(sbi->local_coh_inos))
   sbi->local_coh_inos[sbi->local_coh_count++] = ev->parent_ino;
 }
 spin_unlock_irqrestore(&sbi->local_coh_lock, flags);
 if (sbi->local_coh_initialized)
  queue_work(system_unbound_wq, &sbi->local_coh_work);
}

static void dtfs_local_coh_work_fn(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(work, struct dtfs_sb, local_coh_work);
 u64 inos[64];
 u32 count, i;
 bool full, policy;
 unsigned long flags;

 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting) || !sbi->sb)
  return;
 spin_lock_irqsave(&sbi->local_coh_lock, flags);
 full = sbi->local_coh_full;
 policy = sbi->local_coh_policy;
 count = sbi->local_coh_count;
 if (count)
  memcpy(inos, sbi->local_coh_inos, count * sizeof(inos[0]));
 sbi->local_coh_full = false;
 sbi->local_coh_policy = false;
 sbi->local_coh_count = 0;
 spin_unlock_irqrestore(&sbi->local_coh_lock, flags);

 if (policy) {
  dtfs_qos_sync_from_server(sbi);
  dtfs_acl_sync_from_server(sbi);
 }
 if (full) {
  atomic64_inc(&sbi->coherence_inval_seq);
  atomic64_inc(&sbi->ev_coherence_inval_all);
  if (sbi->coherence_inval_initialized)
   queue_work(system_unbound_wq, &sbi->coherence_inval_work);
  return;
 }
 for (i = 0; i < count; i++) {
  struct inode *inode = ilookup(sbi->sb, (unsigned long)inos[i]);

  if (!inode)
   continue;
  if (S_ISDIR(inode->i_mode)) {
   WRITE_ONCE(DTFS_I(inode)->dir_snapped, false);
  } else if (S_ISREG(inode->i_mode) &&
             !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
             !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
   dtfs_bump_write_gen(inode);
   dtfs_dedup_invalidate_inode(inode);
   dtfs_digest_local_drop(inode);
   down_write(&inode->i_mapping->invalidate_lock);
   if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
       !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
    unmap_mapping_range(inode->i_mapping, 0, 0, 1);
    (void)invalidate_inode_pages2(inode->i_mapping);
   }
   up_write(&inode->i_mapping->invalidate_lock);
   atomic64_inc(&sbi->ev_coherence_inval_ino);
  }
  iput(inode);
 }
}

static int dtfs_local_connect_init(struct dtfs_sb *sbi)
{
 const struct dtfs_local_transport_ops *ops;
 struct dtfs_local_open_args args = {};
 struct dtfs_local_session *sess = NULL;
 u32 granted_caps = 0;
 int ret;

 ops = symbol_get(dtfs_local_transport_ops_v1);
 if (!ops) {
  pr_err("dtfs: transport=local requires dtfs_srv_local.ko loaded\n");
  return -ENOENT;
 }
 if (ops->abi_version != DTFS_LOCAL_TRANSPORT_ABI_V1 || !ops->owner ||
     !ops->open_session || !ops->close_session || !ops->rpc_call) {
  symbol_put(dtfs_local_transport_ops_v1);
  pr_err("dtfs: dtfs_srv_local ABI mismatch (got=0x%x want=0x%x)\n",
         ops->abi_version, DTFS_LOCAL_TRANSPORT_ABI_V1);
  return -EINVAL;
 }
 if (!try_module_get(ops->owner)) {
  symbol_put(dtfs_local_transport_ops_v1);
  return -ENODEV;
 }
 args.abi_version = DTFS_LOCAL_TRANSPORT_ABI_V1;
 args.flags = (sbi->claim_exclusive ? DTFS_LOCAL_OPEN_F_EXCLUSIVE : 0) |
              (sb_rdonly(sbi->sb) ? DTFS_LOCAL_OPEN_F_RDONLY : 0);
 args.mount_id = sbi->mount_id;
 args.owner_tgid = sbi->owner_pid;
 args.mount_uid = sbi->owner_uid;
 args.owner_pidns = sbi->owner_pidns;
 args.client_caps = DTFS_CAP_BATCH | DTFS_CAP_META_BATCH |
                    DTFS_CAP_LOOKUP_OPEN | DTFS_CAP_CLONE |
                    DTFS_CAP_READDIR_COOKIE | DTFS_CAP_USAGE |
                    DTFS_CAP_MOUNT_PREFETCH | DTFS_CAP_JOURNAL_BIG |
                    DTFS_CAP_WRITE_FRAME_4M | DTFS_CAP_DIGEST_VER |
                    DTFS_CAP_WRITE_MTIME | DTFS_CAP_LOCAL_META |
                    DTFS_CAP_JOURNAL_V2 | DTFS_CAP_LOOKUP_BATCH |
                    DTFS_CAP_SNAPSHOT | DTFS_CAP_META_UNLINK |
                    DTFS_CAP_QOS_POLICY | DTFS_CAP_DIST_LOCK |
                    DTFS_CAP_FALLOCATE | DTFS_CAP_PREFIX_ACL;
 ret = ops->open_session(&args, &sess, &granted_caps);
 if (ret) {
  module_put(ops->owner);
  symbol_put(dtfs_local_transport_ops_v1);
  return ret;
 }
 sbi->local_ops = ops;
 sbi->local_sess = sess;
 sbi->caps_granted = granted_caps;
 sbi->meta_batch_ok = !!(granted_caps & DTFS_CAP_META_BATCH) &&
                      !sbi->meta_batch_off;
 sbi->journal_big_ok = !!(granted_caps & DTFS_CAP_JOURNAL_BIG);
 sbi->caps_done = true;
 if (ops->set_coherence_cb)
  (void)ops->set_coherence_cb(sess, dtfs_local_coherence_cb, sbi);
 /* Run CLAIM via local RPC so epoch & single-writer/shared state initialize identically. */
 {
  struct dtfs_slot *slot = &sbi->ctrl_pool.slots[0];

  mutex_lock(&slot->lock);
  slot->deadline = jiffies + DTFS_TIMEOUT;
  ret = dtfs_claim(sbi, slot);
  if (!ret)
   ret = dtfs_caps(sbi, slot);
  mutex_unlock(&slot->lock);
  if (ret) {
   dtfs_local_teardown(sbi);
   return ret;
  }
 }
 pr_info("dtfs: transport=local connected mount_id=%llu caps=0x%x epoch=%llu\n",
         sbi->mount_id, sbi->caps_granted, sbi->claim_epoch);
 return 0;
}

static void dtfs_local_teardown(struct dtfs_sb *sbi)
{
 const struct dtfs_local_transport_ops *ops = sbi->local_ops;
 struct dtfs_local_session *sess = sbi->local_sess;

 if (!ops)
  return;
 sbi->local_sess = NULL;
 sbi->local_ops = NULL;
 if (sess) {
  if (ops->set_coherence_cb)
   (void)ops->set_coherence_cb(sess, NULL, NULL);
  ops->close_session(sess);
 }
 if (ops->owner)
  module_put(ops->owner);
 symbol_put(dtfs_local_transport_ops_v1);
}
/* v0.2 split data-plane ordering barrier (DTFS_DATA_BARRIER = 46).
 * No-op when the mount has no split data channel or clientd did not advertise
 * DTFS_CAP_DATA_BARRIER.  Idempotent across reconnects. */
static int dtfs_data_barrier(struct dtfs_sb *sbi, u64 ino, u32 barrier_flags,
                             u64 offset)
{
 struct dtfs_slot_pool *pool;
 struct dtfs_slot *slot;
 unsigned long deadline;
 unsigned int attempt = 0, max_attempts;
 size_t len = 0;
 int ret;

 if (!sbi || !sbi->has_data_channel || !sbi->data_slots)
  return 0;
 if (!(READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER))
  return 0;
 if (READ_ONCE(sbi->stopping))
  return -ESHUTDOWN;
 pool = sbi->data_slots;
 if (barrier_flags == DTFS_BARRIER_DISCARD) {
  deadline = jiffies + msecs_to_jiffies(2000);
  max_attempts = 2U;
 } else if (barrier_flags == DTFS_BARRIER_FLUSH) {
  unsigned int ms = READ_ONCE(sbi->umounting) ?
                    clamp_t(unsigned int, READ_ONCE(sbi->umount_drain_ms),
                            5000U, 120000U) : 60000U;
  deadline = jiffies + msecs_to_jiffies(ms);
  max_attempts = max_t(unsigned int, 4U, pool->slots_count + 2U);
 } else {
  deadline = jiffies + DTFS_TIMEOUT;
  max_attempts = max_t(unsigned int, 4U, pool->slots_count + 2U);
 }
 for (;;) {
  len = 0;
  slot = dtfs_begin_op_pool(sbi->sb, pool, DTFS_DATA_BARRIER, deadline);
  if (IS_ERR(slot)) {
   ret = PTR_ERR(slot);
  } else {
   ret = dtfs_exchange(sbi, slot, DTFS_DATA_BARRIER, ino, 0, offset, 0,
                       barrier_flags, 0, &len);
   if (!ret && len)
    ret = -EPROTO;
   dtfs_slot_put(sbi, slot);
  }
  if (!ret)
   break;
  if (!(dtfs_transport_retryable(ret) || ret == -EAGAIN) ||
      ++attempt >= max_attempts || time_after_eq(jiffies, deadline) ||
      READ_ONCE(sbi->stopping))
   break;
  atomic64_inc(&sbi->ev_reconnect_retries);
 }
 return ret;
}
/* v0.2 split data-plane cold-inode size reconciliation: query dtfs-clientd
 * (DTFS_BARRIER_PENDING_SIZE=5) for any uncommitted bytes in dirty/inflight/
 * pending_enoent before or after a server stat.  Non-blocking (~20us loopback,
 * zero BOS PUTs).  Falls back to DTFS_BARRIER_FLUSH(ino) if talking to an
 * older dtfs-clientd lacking DTFS_CAP_DATA_BARRIER_SIZE (bit 20). */
static int dtfs_data_pending_size(struct dtfs_sb *sbi, u64 ino,
                                  u64 *pending_size, u64 *pending_flags)
{
 struct dtfs_slot_pool *pool;
 struct dtfs_slot *slot;
 unsigned long deadline;
 unsigned int attempt = 0, max_attempts;
 size_t len = 0;
 u32 caps;
 int ret;

 *pending_size = 0;
 *pending_flags = 0;
 if (!sbi || !sbi->has_data_channel || !sbi->data_slots || !ino)
  return 0;
 if (READ_ONCE(sbi->stopping))
  return -ESHUTDOWN;
 caps = READ_ONCE(sbi->data_caps);
 if (!(caps & DTFS_CAP_DATA_BARRIER))
  return 0;
 if (!(caps & DTFS_CAP_DATA_BARRIER_SIZE)) {
  ret = dtfs_data_barrier(sbi, ino, DTFS_BARRIER_FLUSH, 0);
  if (!ret)
   *pending_flags = DTFS_PENDING_FLAG_RECENT_COMMIT;
  return ret;
 }

 pool = sbi->data_slots;
 deadline = jiffies + DTFS_TIMEOUT;
 max_attempts = max_t(unsigned int, 4U, pool->slots_count + 2U);
 for (;;) {
  len = 0;
  slot = dtfs_begin_op_pool(sbi->sb, pool, DTFS_DATA_BARRIER, deadline);
  if (IS_ERR(slot)) {
   ret = PTR_ERR(slot);
  } else {
   ret = dtfs_exchange(sbi, slot, DTFS_DATA_BARRIER, ino, 0, 0, 0,
                       DTFS_BARRIER_PENDING_SIZE, 0, &len);
   if (!ret) {
    if (len != 16) {
     ret = -EPROTO;
    } else {
     *pending_size = get_unaligned_be64(slot->buffer);
     *pending_flags = get_unaligned_be64(slot->buffer + 8);
    }
   }
   dtfs_slot_put(sbi, slot);
  }
  if (!ret)
   break;
  if (!(dtfs_transport_retryable(ret) || ret == -EAGAIN) ||
      ++attempt >= max_attempts || time_after_eq(jiffies, deadline) ||
      READ_ONCE(sbi->stopping))
   break;
  atomic64_inc(&sbi->ev_reconnect_retries);
 }
 return ret;
}
/* Reconcile a regular-file stat obtained from dtfs-server BEFORE we knew `ino`
 * (LOOKUP / LOOKUP_OPEN / CREATE_OPEN / READDIRPLUS / PREFETCH).  When the
 * inode is not already live in icache, query dtfs-clientd:
 *   - if pending_size > stat->size, raise stat->size to pending_size;
 *   - else if DTFS_PENDING_FLAG_RECENT_COMMIT is set, the commit may have
 *     completed between server LOOKUP and this check: when allow_getattr is
 *     true, re-issue one DTFS_GETATTR(ino); when false (speculative prefetch
 *     holding a metadata slot or dir lock), return -EAGAIN so the caller skips
 *     and lets normal lookup instantiate fresh. */
static int dtfs_reconcile_post_lookup_stat(struct super_block *sb,
                                           struct dtfs_stat *stat,
                                           bool allow_getattr,
                                           bool *has_local_pending_out)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct inode *cached;
 u64 ino, pending_size = 0, pending_flags = 0;
 int ret;

 if (has_local_pending_out)
  *has_local_pending_out = false;
 if (!sbi || !sbi->has_data_channel || be32_to_cpu(stat->kind) != 1)
  return 0;
 ino = be64_to_cpu(stat->ino);
 if (!ino)
  return 0;
 cached = ilookup(sb, ino);
 if (cached) {
  bool has_pending;

  if (!allow_getattr) {
   iput(cached);
   return -EAGAIN;
  }
  has_pending = dtfs_reconcile_live_pending_size(sbi, cached, stat, NULL,
                                                 false, NULL);
  if (has_local_pending_out)
   *has_local_pending_out = has_pending;
  iput(cached);
  return 0;
 }
 ret = dtfs_data_pending_size(sbi, ino, &pending_size, &pending_flags);
 if (ret)
  return ret;
 if (pending_size > 0) {
  if (pending_size > be64_to_cpu(stat->size))
   stat->size = cpu_to_be64(pending_size);
  if (has_local_pending_out)
   *has_local_pending_out = true;
  return 0;
 }
 if (pending_flags & DTFS_PENDING_FLAG_RECENT_COMMIT) {
  u8 response[sizeof(struct dtfs_stat) + sizeof(__be64)];
  struct dtfs_stat *fresh = (struct dtfs_stat *)response;
  size_t flen = 0;

  if (!allow_getattr)
   return -EAGAIN;
  ret = dtfs_rpc(sb, DTFS_GETATTR, ino, 0, 0, 0, 1, NULL, 0,
                 response, sizeof(response), &flen);
  if (ret)
   return ret;
  if (flen != sizeof(response) || be64_to_cpu(fresh->ino) != ino)
   return -EPROTO;
  *stat = *fresh;
  if (be32_to_cpu(stat->kind) == 1 &&
      pending_size > be64_to_cpu(stat->size))
   stat->size = cpu_to_be64(pending_size);
 }
 return 0;
}
/* One DTFS_META_BATCH(35) frame: a bounded, ordered batch of ordinary DTF1
 * operations (wire layout frozen 2026-11-11; authoritative comment in
 * crates/server/src/dtf1_meta.rs).  Requires the CAPS meta-batch grant.
 * Per-item errnos land in errs[]; a failed item never aborts the rest. */
struct dtfs_meta_out {
 u8 opcode;
 u64 ino, fh, offset, size;
 u32 op_flags;
 const void *body;
 size_t body_len;
};
static int dtfs_meta_batch(struct super_block *sb, const struct dtfs_meta_out *items,
                           unsigned int count, u32 *errs)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct dtfs_slot *slot;
 struct dtfs_meta_item *wire;
 size_t at, bodies = 0, len = 0, pos, body_off = 0;
 unsigned int i;
 int ret;
 if (!count || count > DTFS_META_MAX_ITEMS)
  return -EINVAL;
 for (i = 0; i < count; i++)
  bodies += items[i].body_len;
 at = DTFS_META_HEADER_BYTES + (size_t)count * DTFS_META_ITEM_BYTES;
 if (bodies > DTFS_MAX_PAYLOAD || at + bodies > DTFS_MAX_PAYLOAD)
  return -E2BIG;
 slot = dtfs_begin(sb);
 if (IS_ERR(slot))
  return PTR_ERR(slot);
 put_unaligned_be32(count, slot->buffer);
 put_unaligned_be32(bodies, slot->buffer + 4);
 wire = (struct dtfs_meta_item *)(slot->buffer + DTFS_META_HEADER_BYTES);
 for (i = 0; i < count; i++) {
  const struct dtfs_meta_out *item = &items[i];
  wire[i].opcode = item->opcode;
  wire[i].flags = 0; /* explicit ino/fh: no batch-local slot references */
  wire[i].reserved = 0;
  wire[i].reserved2 = 0;
  wire[i].ino = cpu_to_be64(item->ino);
  wire[i].fh = cpu_to_be64(item->fh);
  wire[i].offset = cpu_to_be64(item->offset);
  wire[i].size = cpu_to_be64(item->size);
  wire[i].op_flags = cpu_to_be32(item->op_flags);
  wire[i].body_len = cpu_to_be32(item->body_len);
  wire[i].body_off = cpu_to_be32(body_off);
  wire[i].reserved3 = 0;
  if (item->body_len)
   memcpy(slot->buffer + at + body_off, item->body, item->body_len);
  body_off += item->body_len;
 }
 atomic64_inc(&sbi->ev_meta_batches);
 atomic64_add(count, &sbi->ev_meta_items);
 ret = dtfs_exchange(sbi, slot, DTFS_META_BATCH, 0, 0, 0, 0, 0, at + bodies, &len);
 if (!ret) {
  u32 n, err, plen;
  if (len < 4) {
   ret = -EPROTO;
  } else {
   n = get_unaligned_be32(slot->buffer);
   if (n != count) {
    ret = -EPROTO;
   } else {
    pos = 4;
    for (i = 0; i < count; i++) {
     if (len - pos < 8) {
      ret = -EPROTO;
      break;
     }
     err = get_unaligned_be32(slot->buffer + pos);
     plen = get_unaligned_be32(slot->buffer + pos + 4);
     pos += 8;
     if (plen > len - pos) {
      ret = -EPROTO;
      break;
     }
     errs[i] = err;
     pos += plen;
    }
   }
  }
 }
 dtfs_slot_put(sbi, slot);
 return ret;
}
/* CLOSE delivery runs on a workqueue, never inode eviction: iput() can run in
 * memory-reclaim context where network I/O is forbidden.  The queue is
 * bounded; on overflow the handle is simply abandoned and the server reaps
 * it with the mount lease (tmp semantics, accepted). */
static void dtfs_close_deliver(struct dtfs_sb *sbi, u64 ino, u64 fh)
{
 size_t len;
 dtfs_rpc(sbi->sb, DTFS_CLOSE, ino, fh, 0, 0, 0, NULL, 0, NULL, 0, &len);
}
struct dtfs_close_batch_ctx {
 struct dtfs_close_req *reqs[DTFS_META_MAX_ITEMS];
 struct dtfs_meta_out items[DTFS_META_MAX_ITEMS];
 u32 errs[DTFS_META_MAX_ITEMS];
};
static void dtfs_close_queue_drain(struct dtfs_sb *sbi, unsigned long deadline)
{
 LIST_HEAD(local);
 struct dtfs_close_batch_ctx *ctx;
 spin_lock(&sbi->close_lock);
 list_splice_init(&sbi->close_queue, &local);
 spin_unlock(&sbi->close_lock);
 /* The per-chunk arrays are too large for the stack (W=1 frame limit). */
 ctx = kzalloc(sizeof(*ctx), GFP_KERNEL);
 if (!ctx) {
  struct dtfs_close_req *req, *tmp;
  list_for_each_entry_safe(req, tmp, &local, node) {
   list_del(&req->node);
   atomic_dec(&sbi->close_queued);
   if (time_before(jiffies, deadline))
    dtfs_close_deliver(sbi, req->ino, req->fh);
   kfree(req);
   cond_resched();
  }
  return;
 }
 while (!list_empty(&local)) {
  struct dtfs_close_req *req, *tmp;
  unsigned int count = 0, i;
  bool send = time_before(jiffies, deadline);
  list_for_each_entry_safe(req, tmp, &local, node) {
   if (count == DTFS_META_MAX_ITEMS)
    break;
   list_del(&req->node);
   atomic_dec(&sbi->close_queued);
   ctx->reqs[count] = req;
   memset(&ctx->items[count], 0, sizeof(ctx->items[count]));
   ctx->items[count].opcode = DTFS_CLOSE;
   ctx->items[count].ino = req->ino;
   ctx->items[count].fh = req->fh;
   count++;
  }
  if (!count)
   break;
  if (send && sbi->meta_batch_ok) {
   /* Up to 32 CLOSEs ride one DTFS_META_BATCH(35) frame instead of 32
    * single-op round trips (create/write/close workloads).  Per-item errnos
    * are ignored: CLOSE delivery was always fire-and-forget. */
   if (dtfs_meta_batch(sbi->sb, ctx->items, count, ctx->errs)) {
    /* Frame-level failure (server without the grant despite CAPS, transport
     * reset): fall back to single-op delivery for this chunk, but never pin
     * the workqueue on a dead server -- each single op can burn the whole
     * RPC deadline.  CLOSE is fire-and-forget; the lease reaps the rest. */
    for (i = 0; i < count && time_before(jiffies, deadline); i++)
     dtfs_close_deliver(sbi, ctx->reqs[i]->ino, ctx->reqs[i]->fh);
   }
  } else if (send) {
   for (i = 0; i < count && time_before(jiffies, deadline); i++)
    dtfs_close_deliver(sbi, ctx->reqs[i]->ino, ctx->reqs[i]->fh);
  }
  for (i = 0; i < count; i++)
   kfree(ctx->reqs[i]);
  cond_resched();
 }
 kfree(ctx);
}
static void dtfs_close_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(work, struct dtfs_sb, close_work);
 if (READ_ONCE(sbi->stopping))
  return;
 dtfs_close_queue_drain(sbi, jiffies + DTFS_TIMEOUT);
}
/* K-P0-2: asynchronous DTFS_BARRIER_DISCARD queue drained on system_unbound_wq.
 * Never performs TCP I/O inside dtfs_evict_inode() (memory-reclaim safe). */
static void dtfs_discard_queue_drain(struct dtfs_sb *sbi, bool send)
{
 LIST_HEAD(local);
 struct dtfs_discard_req *req, *tmp;
 unsigned long deadline = jiffies + DTFS_TIMEOUT;

 spin_lock(&sbi->discard_lock);
 list_splice_init(&sbi->discard_queue, &local);
 atomic_set(&sbi->discard_queued, 0);
 spin_unlock(&sbi->discard_lock);
 list_for_each_entry_safe(req, tmp, &local, node) {
  list_del(&req->node);
  if (send && !READ_ONCE(sbi->stopping) && time_before(jiffies, deadline)) {
   if (!dtfs_data_barrier(sbi, req->ino, DTFS_BARRIER_DISCARD, 0))
    atomic64_inc(&sbi->ev_discard_sent);
  } else if (send) {
   atomic64_inc(&sbi->ev_discard_dropped);
  }
  kfree(req);
  cond_resched();
 }
}
static void dtfs_discard_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(work, struct dtfs_sb, discard_work);

 dtfs_discard_queue_drain(sbi, !READ_ONCE(sbi->stopping));
}
static void dtfs_queue_discard(struct dtfs_sb *sbi, u64 ino)
{
 struct dtfs_discard_req *req;

 if (!sbi || !ino || !sbi->has_data_channel ||
     !(READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER) ||
     !sbi->discard_work_initialized || READ_ONCE(sbi->stopping))
  return;
 req = kmalloc(sizeof(*req), GFP_ATOMIC | __GFP_NOWARN);
 if (!req) {
  atomic64_inc(&sbi->ev_discard_dropped);
  return;
 }
 req->ino = ino;
 spin_lock(&sbi->discard_lock);
 if (READ_ONCE(sbi->stopping) ||
     atomic_read(&sbi->discard_queued) >= DTFS_DISCARD_QUEUE_MAX) {
  spin_unlock(&sbi->discard_lock);
  kfree(req);
  atomic64_inc(&sbi->ev_discard_dropped);
  return;
 }
 atomic_inc(&sbi->discard_queued);
 list_add_tail(&req->node, &sbi->discard_queue);
 spin_unlock(&sbi->discard_lock);
 atomic64_inc(&sbi->ev_discard_queued);
 queue_work(system_unbound_wq, &sbi->discard_work);
}
/* D5 (2026-11-18 wire evidence): one CLOSE per fh parked behind a live
 * in-flight count.  All helpers take only the leaf fh_track_lock; delivery is
 * submitted after it is dropped.  A parked close escapes at its deadline
 * (CLOSE-with-drain, counted) or at teardown. */
static struct dtfs_fh_track *dtfs_fh_track_lookup_locked(struct dtfs_sb *sbi,
                                                         u64 fh)
{
 struct dtfs_fh_track *e;
 u32 b = hash_64(fh, 8) % DTFS_FH_TRACK_BUCKETS;

 hlist_for_each_entry(e, &sbi->fh_tracks[b], node) {
  if (e->fh == fh)
   return e;
 }
 return NULL;
}

/* Submit one CLOSE (or fall back to an inline RPC when the queue is full). */
static void dtfs_close_submit(struct dtfs_sb *sbi, u64 ino, u64 fh)
{
 struct dtfs_close_req *req = kmalloc(sizeof(*req), GFP_ATOMIC);

 if (req) {
  req->ino = ino;
  req->fh = fh;
  spin_lock(&sbi->close_lock);
  if (atomic_read(&sbi->close_queued) < DTFS_CLOSE_QUEUE_MAX) {
   atomic_inc(&sbi->close_queued);
   list_add_tail(&req->node, &sbi->close_queue);
   spin_unlock(&sbi->close_lock);
   if (sbi->close_work_initialized && !READ_ONCE(sbi->stopping))
    queue_work(system_unbound_wq, &sbi->close_work);
   return;
  }
  spin_unlock(&sbi->close_lock);
  kfree(req);
 }
 if (!in_atomic()) {
  size_t len = 0;
  int ret = dtfs_rpc(sbi->sb, DTFS_CLOSE, ino, fh, 0, 0, 0, NULL, 0, NULL,
                     0, &len);

  atomic64_inc(&sbi->ev_close_sync);
  if (ret && ret != -EBADF && ret != -ENOENT && ret != -ESTALE)
   atomic64_inc(&sbi->ev_close_err);
 }
}

static void dtfs_fh_track_inc(struct dtfs_sb *sbi, u64 fh)
{
 struct dtfs_fh_track *e;
 u32 b;

 if (!fh || !sbi)
  return;
 b = hash_64(fh, 8) % DTFS_FH_TRACK_BUCKETS;
 spin_lock(&sbi->fh_track_lock);
 e = dtfs_fh_track_lookup_locked(sbi, fh);
 if (!e) {
  e = kzalloc(sizeof(*e), GFP_ATOMIC);
  if (e) {
   e->fh = fh;
   atomic_set(&e->inflight, 0);
   hlist_add_head(&e->node, &sbi->fh_tracks[b]);
  }
 }
 if (e)
  atomic_inc(&e->inflight);
 spin_unlock(&sbi->fh_track_lock);
}

static void dtfs_fh_track_dec(struct dtfs_sb *sbi, u64 fh)
{
 struct dtfs_fh_track *e;
 struct dtfs_close_req *req = NULL;
 u64 ino = 0;

 if (!fh || !sbi)
  return;
 spin_lock(&sbi->fh_track_lock);
 e = dtfs_fh_track_lookup_locked(sbi, fh);
 if (!e) {
  spin_unlock(&sbi->fh_track_lock);
  return;
 }
 if (atomic_dec_return(&e->inflight) <= 0) {
  if (e->close_pending && e->deferred) {
   req = e->deferred;
   ino = req->ino;
  }
  e->deferred = NULL;
  e->close_pending = false;
  hlist_del(&e->node);
  kfree(e);
 }
 spin_unlock(&sbi->fh_track_lock);
 /* No deferred close was pulled: nothing else to do.  (kfree below is
  * NULL-safe; the early return documents that the submit only follows a
  * parked request.) */
 if (!req)
  return;
 kfree(req);
 dtfs_close_submit(sbi, ino, fh);
}

/* Arm (or pass through) a close request.  Returns true when @req now belongs
 * to the tracker; false means the caller must enqueue it normally. */
static bool dtfs_fh_track_arm(struct dtfs_sb *sbi, struct dtfs_close_req *req)
{
 struct dtfs_fh_track *e;
 bool armed = false;

 if (!sbi)
  return false;
 spin_lock(&sbi->fh_track_lock);
 e = dtfs_fh_track_lookup_locked(sbi, req->fh);
 if (e && atomic_read(&e->inflight) > 0) {
  if (!e->close_pending) {
   e->close_pending = true;
   e->deferred = req;
   e->deadline = jiffies + DTFS_TIMEOUT;
   atomic64_inc(&sbi->ev_close_deferred);
   armed = true;
  }
 } else if (e) {
  hlist_del(&e->node);
  kfree(e);
 }
 spin_unlock(&sbi->fh_track_lock);
 if (armed)
  mod_delayed_work(system_unbound_wq, &sbi->close_timeout_work,
                   DTFS_TIMEOUT);
 return armed;
}

/* Deadline escape: deliver parked closes even though frames are still in
 * flight (CLOSE-with-drain; counted), and re-arm for the remaining ones. */
static void dtfs_close_timeout_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(to_delayed_work(work), struct dtfs_sb,
                                    close_timeout_work);
 struct dtfs_fh_track *e;
 struct hlist_node *tmp;
 struct dtfs_close_req *req, *nreq;
 LIST_HEAD(gone);
 u32 b;
 bool more = false;

 spin_lock(&sbi->fh_track_lock);
 for (b = 0; b < DTFS_FH_TRACK_BUCKETS; b++) {
  hlist_for_each_entry_safe(e, tmp, &sbi->fh_tracks[b], node) {
   if (!e->close_pending || !e->deferred)
    continue;
   if (time_after_eq(jiffies, e->deadline)) {
    req = e->deferred;
    e->deferred = NULL;
    e->close_pending = false;
    atomic64_inc(&sbi->ev_close_deferred_forced);
    list_add_tail(&req->node, &gone);
   } else {
    more = true;
   }
  }
 }
 spin_unlock(&sbi->fh_track_lock);
 list_for_each_entry_safe(req, nreq, &gone, node) {
  list_del(&req->node);
  dtfs_close_submit(sbi, req->ino, req->fh);
  kfree(req);
 }
 /* Anything still parked has a fresh deadline; make sure the work re-runs
  * (a completion would have delivered it earlier). */
 if (more)
  mod_delayed_work(system_unbound_wq, &sbi->close_timeout_work,
                   msecs_to_jiffies(500));
}

/* Teardown: every parked close is force-delivered before the close queue
 * drains for good. */
static void dtfs_fh_track_flush_deferred(struct dtfs_sb *sbi)
{
 struct dtfs_fh_track *e;
 struct hlist_node *tmp;
 struct dtfs_close_req *req, *nreq;
 LIST_HEAD(gone);
 u32 b;

 spin_lock(&sbi->fh_track_lock);
 for (b = 0; b < DTFS_FH_TRACK_BUCKETS; b++) {
  hlist_for_each_entry_safe(e, tmp, &sbi->fh_tracks[b], node) {
   if (!e->close_pending || !e->deferred)
    continue;
   req = e->deferred;
   e->deferred = NULL;
   e->close_pending = false;
   atomic64_inc(&sbi->ev_close_deferred_forced);
   list_add_tail(&req->node, &gone);
  }
 }
 spin_unlock(&sbi->fh_track_lock);
 list_for_each_entry_safe(req, nreq, &gone, node) {
  list_del(&req->node);
  dtfs_close_submit(sbi, req->ino, req->fh);
  kfree(req);
 }
}

static void dtfs_queue_close(struct inode *inode, u64 fh)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_close_req *req;
 if (!fh)
  return;
 req = kmalloc(sizeof(*req), GFP_ATOMIC);
 if (req) {
  req->ino = inode->i_ino;
  req->fh = fh;
  if (dtfs_fh_track_arm(sbi, req))
   return;
  spin_lock(&sbi->close_lock);
  if (atomic_read(&sbi->close_queued) < DTFS_CLOSE_QUEUE_MAX) {
   atomic_inc(&sbi->close_queued);
   list_add_tail(&req->node, &sbi->close_queue);
   spin_unlock(&sbi->close_lock);
   if (sbi->close_work_initialized && !READ_ONCE(sbi->stopping))
    queue_work(system_unbound_wq, &sbi->close_work);
   return;
  }
  spin_unlock(&sbi->close_lock);
  kfree(req);
 }
 /* G14: a dropped CLOSE pins the server-side handle forever (the server
  * only releases a handle on CLOSE), so an overflowed queue eventually
  * saturates the server's handle index and every later OPEN fails EMFILE.
  * All callers are sleepable process contexts (release/evict/open/ensure);
  * fall back to an in-band CLOSE and count it instead of dropping.  Only a
  * genuinely atomic caller keeps the old drop, now counted. */
 if (in_atomic()) {
  atomic64_inc(&sbi->ev_close_dropped);
  return;
 }
 {
  size_t len = 0;
  int ret = dtfs_rpc(sbi->sb, DTFS_CLOSE, inode->i_ino, fh, 0, 0, 0,
                     NULL, 0, NULL, 0, &len);

  atomic64_inc(&sbi->ev_close_sync);
  /* EBADF/ENOENT/ESTALE: the handle is already gone server-side (or the
   * mount epoch moved), which is exactly what this CLOSE wanted. */
  if (ret && ret != -EBADF && ret != -ENOENT && ret != -ESTALE)
   atomic64_inc(&sbi->ev_close_err);
 }
}
/* Keep the server-side inode alive while the client still holds the VFS
 * inode.  The server reaps an unlinked inode as soon as its last handle
 * closes (core fs.reap), but overlayfs keeps reopening the real file by
 * inode (ovl_real_fdget -> ovl_open_realfile -> OPEN(ino)) after a copy-up
 * while an older fd is still open; if the inode was reaped, that reopen
 * returns ENOENT and close(2) fails with "No such file or directory".
 * A pin is one read-only handle stored in the inode and closed at eviction,
 * so OPEN(ino) keeps working exactly as long as any VFS reference exists.
 * Best effort: the rename itself must not fail because a pin could not be
 * taken (counters record it). */
static void dtfs_pin_inode(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 __be64 fh;
 size_t len = 0;
 u64 pin;
 int ret;
 if (!S_ISREG(inode->i_mode))
  return;
 mutex_lock(&di->wb_lock);
 if (di->pin_fh || di->tmp_fh) {
  mutex_unlock(&di->wb_lock);
  return;
 }
 mutex_unlock(&di->wb_lock);
 if (dtfs_meta_gate(inode))
  return;
 ret = dtfs_rpc(inode->i_sb, DTFS_OPEN, inode->i_ino, 0, 0, 0, O_RDONLY,
                NULL, 0, &fh, sizeof(fh), &len);
 if (ret || len != sizeof(fh) || !be64_to_cpu(fh)) {
  atomic64_inc(&sbi->ev_pin_failed);
  pr_warn_ratelimited("dtfs: pin ino=%lu OPEN failed ret=%d nlink=%u\n",
                      inode->i_ino, ret, inode->i_nlink);
  return;
 }
 pin = be64_to_cpu(fh);
 mutex_lock(&di->wb_lock);
 if (di->pin_fh || di->tmp_fh) {
  mutex_unlock(&di->wb_lock);
  dtfs_queue_close(inode, pin);
  return;
 }
 di->pin_fh = pin;
 mutex_unlock(&di->wb_lock);
 atomic64_inc(&sbi->ev_pin_opened);
 pr_debug("dtfs: pin ino=%lu opened fh=%llu nlink=%u\n",
          inode->i_ino, (unsigned long long)pin, inode->i_nlink);
}
static umode_t dtfs_type(u32 kind)
{
 switch (kind) {
 case 1: return S_IFREG; case 2: return S_IFDIR; case 3: return S_IFLNK;
 case 4: return S_IFIFO; case 5: return S_IFSOCK;
 case 6: return S_IFCHR; case 7: return S_IFBLK;
 default: return 0;
 }
}
static int dtfs_apply_stat_ext(struct inode *inode, const struct dtfs_stat *stat,
                               u64 remote_gen, bool has_gen,
                               bool has_local_pending, bool *content_changed)
{
 umode_t type = dtfs_type(be32_to_cpu(stat->kind));
 u64 size = be64_to_cpu(stat->size);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);
 bool is_new = !!(inode->i_state & I_NEW);
 loff_t old_size = i_size_read(inode);
 umode_t old_mode = inode->i_mode;
 struct timespec64 old_mtime = inode_get_mtime(inode);
 struct timespec64 new_mtime = ns_to_timespec64(be64_to_cpu(stat->mtime_ns));
 struct timespec64 old_ctime = inode_get_ctime(inode);
 struct timespec64 new_ctime = ns_to_timespec64(be64_to_cpu(stat->ctime_ns));
 u64 old_gen = READ_ONCE(di->server_gen);
 bool local_dirty = has_local_pending ||
                    mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
                    mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK);
 /* The local-authority branch exists for the cache-first attr_sync queue
  * only (mode/owner changes ride it and a stat reply can predate them).
  * An exclusive claim alone is NOT enough: on a durable mount without the
  * journal (e.g. the rust-server venue, which grants no LOCAL_META), the
  * synchronous SETATTR reply is the truth -- keeping the local pre-chmod
  * mode discarded it and chmod 0444 stayed 0644 in the live mount until
  * inode eviction (A03 ops.perm.read_denied / verify.file hot-vs-cold). */
 bool keep = !is_new && dtfs_cache_first(sbi);
 if (content_changed)
  *content_changed = false;
 if ((inode->i_mode&S_IFMT) && (inode->i_mode&S_IFMT)!=type)return -ESTALE;
 if (!type || !be64_to_cpu(stat->ino) || size > MAX_LFS_FILESIZE)
  return -EPROTO;
 /* Speed mode owns attribute authority: a stat reply can predate a chmod/
  * chown still sitting in the attr_sync queue (or a local utimes), and
  * taking it would resurrect the pre-change mode in the live mount (the
  * docker image-layer /tmp 1777->1755 class of bug).  Keep the local rwx
  * bits and owner for already-instantiated inodes; a fresh inode still
  * takes the server's values.  Capture the local mode BEFORE writing the
  * server value: an earlier draft read it back afterwards, so the keep
  * branch was a no-op. */
 {
  umode_t local_mode = inode->i_mode;

  inode->i_mode = type | ((keep ? local_mode : be32_to_cpu(stat->mode)) & 07777);
  if (!keep) {
   i_uid_write(inode, be32_to_cpu(stat->uid));
   i_gid_write(inode, be32_to_cpu(stat->gid));
  }
 }
 set_nlink(inode, be32_to_cpu(stat->nlink));
 /* A server stat can predate locally dirty page data: writeback is
  * asynchronous, so LINK/RENAME/SETATTR/GETATTR replies often still carry
  * the old (smaller) size.  Taking it would put the dirty pages beyond EOF,
  * where writeback skips them: the data is lost and the mapping's dirty
  * mark never clears, so every later fsync spins to its EBUSY deadline
  * (docker/overlay O_TMPFILE+linkat regression, A23 P0).  Keep the local
  * size until the dirty set has drained; explicit truncates shrink the
  * inode locally before their stat is applied and never hit this.
  *
  * Writeback in flight needs the same protection as dirty pages: under
  * budget pressure dtfs_dentry_delete drops the dentry at close, so the
  * re-open's LOOKUP_OPEN reply can arrive after write_cache_pages cleared
  * PAGECACHE_TAG_DIRTY but before the WRITE frame reached the server.  The
  * stale (0 or partial) size then rolled i_size back under a live write and
  * rustc failed archiving its own just-written object with "memory map must
  * have a non-zero length" (RBS-1 0-byte .o).  An exclusive claim is the
  * single writer by contract, so its local size is the authority outright:
  * only an explicit truncate (which sets i_size before applying the reply)
  * may shrink an instantiated inode. */
 if (size < i_size_read(inode)) {
  if (!is_new)
   atomic64_inc(&sbi->ev_stat_shrink_kept);
  if (keep || local_dirty)
   size = i_size_read(inode);
 }
 i_size_write(inode, size);
 {
  u64 blocks;

  inode->i_blocks = dtfs_inode_alloc_blocks(inode, &blocks) ?
    blocks : DIV_ROUND_UP_ULL(size, 512);
 }
 {
  bool keep_mtime = !is_new &&
   (keep ||
    (READ_ONCE(di->mtime_dirty) && dtfs_journal_ok(sbi)) ||
    local_dirty ||
    (dtfs_journal_ok(sbi) &&
     READ_ONCE(di->attr_seq) >
     (u64)max_t(s64, atomic64_read(&sbi->journal_applied), 0)));

  if (!keep)
   inode_set_atime_to_ts(inode, ns_to_timespec64(be64_to_cpu(stat->atime_ns)));
  if (!keep_mtime) {
   inode_set_mtime_to_ts(inode, new_mtime);
   if (!keep)
    inode_set_ctime_to_ts(inode, new_ctime);
  }
 }
 if (has_gen && remote_gen && (is_new || !local_dirty))
  WRITE_ONCE(di->server_gen, remote_gen);
 if (!is_new && !keep &&
     (!dtfs_is_single_writer(sbi) ||
      timespec64_compare(&old_ctime, &new_ctime) != 0 ||
      old_mode != inode->i_mode ||
      (has_gen && remote_gen != 0 && old_gen != 0 && remote_gen != old_gen)))
  forget_all_cached_acls(inode);
 /* v0.3 P0-2: strictly lock-free content-change detection.  Never acquire
  * invalidate_lock or issue RPCs here (fallocate/setattr call dtfs_apply_stat
  * while holding invalidate_lock).  Safe outer VFS paths inspect
  * *content_changed and run dtfs_invalidate_remote_content().  Never trigger
  * on ctime_ns alone. */
 if (content_changed && !is_new && S_ISREG(inode->i_mode) &&
     !local_dirty && !keep) {
  if ((loff_t)size != old_size ||
      timespec64_compare(&old_mtime, &new_mtime) != 0 ||
      (has_gen && remote_gen != 0 && old_gen != 0 && remote_gen != old_gen))
   *content_changed = true;
 }
 if (S_ISCHR(inode->i_mode) || S_ISBLK(inode->i_mode))
  inode->i_rdev = new_decode_dev(be32_to_cpu(stat->rdev));
 return 0;
}
static int dtfs_apply_stat(struct inode *inode, const struct dtfs_stat *stat)
{
 return dtfs_apply_stat_ext(inode, stat, 0, false, false, NULL);
}
/* v0.3 P0-2: safe outer sleepable invalidation for shared-mode remote content
 * changes.  MUST ONLY be called from sleepable VFS/proc paths where
 * inode->i_mapping->invalidate_lock is NOT held (dtfs_dentry_revalidate,
 * dtfs_open, dtfs_getattr, dtfs_iget_common, /proc/.../coherence).
 * Invalidates lower read caches / clientd ReadPlans BEFORE evicting page
 * cache under invalidate_lock so concurrent page faults cannot re-fetch
 * stale bytes. */
static void dtfs_invalidate_remote_content(struct inode *inode, bool force)
{
 struct dtfs_sb *sbi;
 struct dtfs_inode *di;

 if (!inode || !S_ISREG(inode->i_mode))
  return;
 sbi = DTFS_SB(inode->i_sb);
 if (!force && dtfs_is_single_writer(sbi))
  return;
 if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
  return;
 di = DTFS_I(inode);
 atomic64_inc(&di->write_gen);
 dtfs_dedup_invalidate_inode(inode);
 dtfs_ext_reset(inode, false);
 dtfs_digest_local_drop(inode);
 WRITE_ONCE(di->mtime_dirty, false);
 if (sbi->has_data_channel &&
     (READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER))
  (void)dtfs_data_barrier(sbi, inode->i_ino, DTFS_BARRIER_INVALIDATE, 0);
 down_write(&inode->i_mapping->invalidate_lock);
 if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
     !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
  unmap_mapping_range(inode->i_mapping, 0, 0, 1);
  (void)invalidate_inode_pages2(inode->i_mapping);
 }
 up_write(&inode->i_mapping->invalidate_lock);
 atomic64_inc(&sbi->ev_coherence_inval);
}
/* Reconcile a live inode's remote stat with non-blocking DTFS_BARRIER_PENDING_SIZE(5)
 * on split data channels so shared-mode stat/open/revalidate between kernel writeback
 * and close() never shrinks i_size back to pre-commit server size or falsely purges
 * local page cache.  Also closes the GETATTR/LOOKUP -> CommitDataBatch -> PENDING_SIZE
 * micro-race via a single DTFS_GETATTR retry gated on RECENT_COMMIT && stat.size < i_size
 * (zero steady-state overhead).  Returns true when local uncommitted bytes exist. */
static bool dtfs_reconcile_live_pending_size(struct dtfs_sb *sbi,
                                             struct inode *inode,
                                             struct dtfs_stat *stat,
                                             u64 *remote_gen,
                                             bool want_gen,
                                             u64 *remote_blocks)
{
 u64 pending_size = 0, pending_flags = 0;

 if (!sbi || !sbi->has_data_channel || !inode || !S_ISREG(inode->i_mode))
  return false;
 if (!(READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER))
  return false;
 if (dtfs_data_pending_size(sbi, inode->i_ino, &pending_size, &pending_flags))
  return READ_ONCE(DTFS_I(inode)->clientd_written);
 if (pending_size > 0) {
  if (pending_size > be64_to_cpu(stat->size))
   stat->size = cpu_to_be64(pending_size);
  return true;
 }
 if (pending_flags & DTFS_PENDING_FLAG_RECENT_COMMIT) {
  struct timespec64 cur_mtime = inode_get_mtime(inode);
  struct timespec64 stat_mtime = ns_to_timespec64(be64_to_cpu(stat->mtime_ns));
  u64 cur_gen = READ_ONCE(DTFS_I(inode)->server_gen);
  bool stale_size = (loff_t)be64_to_cpu(stat->size) < i_size_read(inode);
  bool stale_mtime = timespec64_compare(&stat_mtime, &cur_mtime) != 0;
  bool stale_gen = !want_gen || !remote_gen || !cur_gen ||
                   *remote_gen <= cur_gen;

  if (stale_size || stale_mtime || stale_gen) {
   u8 fresh_buf[sizeof(struct dtfs_stat) + sizeof(__be64)];
   struct dtfs_stat *fresh = (struct dtfs_stat *)fresh_buf;
   u32 rflags = (want_gen && remote_gen) ? DTFS_GETATTR_FLAG_GEN :
                (remote_blocks ? 1 : 0);
   size_t flen = 0;
   int rret = dtfs_rpc(inode->i_sb, DTFS_GETATTR, inode->i_ino, 0, 0, 0,
                       rflags, NULL, 0, fresh_buf, sizeof(fresh_buf), &flen);
   if (!rret && be64_to_cpu(fresh->ino) == inode->i_ino) {
    if (rflags == DTFS_GETATTR_FLAG_GEN && flen == sizeof(fresh_buf)) {
     *stat = *fresh;
     *remote_gen = get_unaligned_be64(fresh_buf + sizeof(*fresh));
    } else if (rflags == 1 && flen == sizeof(fresh_buf)) {
     *stat = *fresh;
     *remote_blocks = get_unaligned_be64(fresh_buf + sizeof(*fresh));
    } else if (rflags == 0 && flen == sizeof(struct dtfs_stat)) {
     *stat = *fresh;
    }
   }
  }
 }
 return false;
}
/* v0.3 P0-2: shared-mode stat refresh with DTFS_GETATTR_FLAG_GEN(2) when
 * DTFS_CAP_DIGEST_VER is granted; falls back cleanly to flags=1 (st_blocks)
 * so sparse files preserve accurate block counts. */
static int dtfs_refresh_gen(struct inode *inode, bool *content_changed)
{
 u8 response[sizeof(struct dtfs_stat) + 2 * sizeof(__be64)];
 struct dtfs_stat *stat = (struct dtfs_stat *)response;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 bool local_blocks = dtfs_inode_alloc_blocks(inode, NULL);
 bool want_gen = !dtfs_is_single_writer(sbi) && dtfs_digest_ver_ok(sbi);
 bool want_blocks = !local_blocks;
 bool has_local_pending;
 u32 flags = (want_gen ? DTFS_GETATTR_FLAG_GEN : 0U) |
             (want_blocks ? DTFS_GETATTR_FLAG_BLOCKS : 0U);
 u64 remote_gen = 0, remote_blocks = 0;
 bool have_blocks = false;
 size_t len = 0;
 int ret;

 if (content_changed)
  *content_changed = false;
 ret = dtfs_rpc(inode->i_sb, DTFS_GETATTR, inode->i_ino, 0, 0, 0,
                flags, NULL, 0, response, sizeof(response), &len);
 if (ret == -EINVAL && flags == DTFS_GETATTR_FLAG_BOTH) {
  /* Older server without combined FLAG_BOTH: fall back to FLAG_GEN first. */
  flags = DTFS_GETATTR_FLAG_GEN;
  want_blocks = false;
  len = 0;
  ret = dtfs_rpc(inode->i_sb, DTFS_GETATTR, inode->i_ino, 0, 0, 0,
                 flags, NULL, 0, response, sizeof(response), &len);
 }
 if (ret == -EINVAL && want_gen) {
  want_gen = false;
  want_blocks = !local_blocks;
  flags = want_blocks ? DTFS_GETATTR_FLAG_BLOCKS : 0U;
  len = 0;
  ret = dtfs_rpc(inode->i_sb, DTFS_GETATTR, inode->i_ino, 0, 0, 0,
                 flags, NULL, 0, response, sizeof(response), &len);
 }
 if (ret)
  return ret;
 if (be64_to_cpu(stat->ino) != inode->i_ino)
  return -EPROTO;
 if (flags == DTFS_GETATTR_FLAG_BOTH) {
  if (len == sizeof(struct dtfs_stat) + 2 * sizeof(__be64)) {
   remote_blocks = get_unaligned_be64(response + sizeof(*stat));
   remote_gen = get_unaligned_be64(response + sizeof(*stat) + sizeof(__be64));
   have_blocks = true;
  } else if (len == sizeof(struct dtfs_stat) + sizeof(__be64)) {
   /* Compat server returning only gen on flags & 2. */
   remote_gen = get_unaligned_be64(response + sizeof(*stat));
   want_blocks = false;
  } else {
   return -EPROTO;
  }
 } else if (want_gen) {
  if (len != sizeof(struct dtfs_stat) + sizeof(__be64))
   return -EPROTO;
  remote_gen = get_unaligned_be64(response + sizeof(*stat));
 } else if (flags == DTFS_GETATTR_FLAG_BLOCKS) {
  if (len != sizeof(struct dtfs_stat) + sizeof(__be64))
   return -EPROTO;
  remote_blocks = get_unaligned_be64(response + sizeof(*stat));
  have_blocks = true;
 } else if (len != sizeof(struct dtfs_stat)) {
  return -EPROTO;
 }
 has_local_pending = dtfs_reconcile_live_pending_size(
     sbi, inode, stat, &remote_gen, want_gen,
     have_blocks ? &remote_blocks : NULL);
 ret = dtfs_apply_stat_ext(inode, stat, remote_gen, want_gen, has_local_pending,
                           has_local_pending ? NULL : content_changed);
 if (!ret && have_blocks && !has_local_pending &&
     !dtfs_inode_alloc_blocks(inode, NULL))
  inode->i_blocks = remote_blocks;
 if (!ret)
  WRITE_ONCE(DTFS_I(inode)->stale, false);
 return ret;
}
static int dtfs_refresh(struct inode *inode)
{
 u8 response[sizeof(struct dtfs_stat)+sizeof(__be64)];
 struct dtfs_stat *stat=(struct dtfs_stat *)response;
 bool local_blocks=dtfs_inode_alloc_blocks(inode,NULL);
 size_t len;
 int ret=dtfs_rpc(inode->i_sb,DTFS_GETATTR,inode->i_ino,0,0,0,
                  local_blocks?0:1,NULL,0,response,sizeof(response),&len);
 if(ret)return ret;
 if(be64_to_cpu(stat->ino)!=inode->i_ino)return -EPROTO;
 /* B07 review fix: an exclusive mount's authoritative written-extent map
  * is fresher than the server's view, and the server-side block walk is
  * O(extents) -- so the allocation is not even fetched there.  The server
  * number only fills in for everything else. */
 if(local_blocks){
  if(len!=sizeof(struct dtfs_stat))return -EPROTO;
 }else if(len!=sizeof(response)){
  return -EPROTO;
 }
 ret=dtfs_apply_stat(inode,stat);
 if(!ret&&!local_blocks&&!dtfs_inode_alloc_blocks(inode,NULL))
  inode->i_blocks=get_unaligned_be64(response+sizeof(*stat));
 return ret;
}
static inline void dtfs_note_ino_seen(struct dtfs_sb *sbi, u64 ino)
{
 s64 want = (s64)(ino + 1);
 s64 cur = atomic64_read(&sbi->ino_high_water);

 while (want > cur) {
  s64 prev = atomic64_cmpxchg(&sbi->ino_high_water, cur, want);

  if (prev == cur)
   break;
  cur = prev;
 }
}
static struct inode *dtfs_iget_common(struct super_block *sb,
                                      const struct dtfs_stat *stat,
                                      bool must_be_new,
                                      bool has_local_pending)
{
 struct inode *inode;
 bool content_changed = false;
 int ret;
 u64 ino = be64_to_cpu(stat->ino);
 if (!ino)
  return ERR_PTR(-EPROTO);
 dtfs_note_ino_seen(DTFS_SB(sb), ino);
 inode = iget_locked(sb, ino);
 if (!inode)
  return ERR_PTR(-ENOMEM);
 if (must_be_new && !(inode->i_state & I_NEW)) {
  iput(inode);
  return ERR_PTR(-EAGAIN);
 }
 if (inode->i_state & I_NEW)
  atomic64_inc(&DTFS_SB(sb)->ev_iget_new);
 ret = dtfs_apply_stat_ext(inode, stat, 0, false, has_local_pending,
                           has_local_pending ? NULL : &content_changed);
 if (ret) {
  if (inode->i_state & I_NEW)
   iget_failed(inode);
  else
   iput(inode);
  return ERR_PTR(ret);
 }
 if (inode->i_state & I_NEW) {
  inode->i_mapping->a_ops = &dtfs_aops;
  mapping_set_gfp_mask(inode->i_mapping,
                       GFP_NOFS | __GFP_HIGHMEM | __GFP_MOVABLE |
                       __GFP_RETRY_MAYFAIL);
  if (S_ISDIR(inode->i_mode)) {
   inode->i_op = &dtfs_dir_iops;
   inode->i_fop = &dtfs_dir_fops;
  } else if (S_ISLNK(inode->i_mode)) {
   inode->i_op = &dtfs_link_iops;
  } else if (S_ISREG(inode->i_mode)) {
   inode->i_op = &dtfs_file_iops;
   inode->i_fop = &dtfs_file_fops;
  } else {
   init_special_inode(inode, inode->i_mode, new_decode_dev(be32_to_cpu(stat->rdev)));
   inode->i_op = &dtfs_file_iops;
  }
  if (!xa_err(xa_store(&DTFS_SB(sb)->live_inodes, inode->i_ino, inode,
                       GFP_NOFS | __GFP_NOWARN)))
   DTFS_I(inode)->live_inodes_registered = true;
  unlock_new_inode(inode);
 } else if (content_changed) {
  dtfs_invalidate_remote_content(inode, false);
 }
 return inode;
}
static struct inode *dtfs_iget_pending(struct super_block *sb,
                                       const struct dtfs_stat *stat,
                                       bool has_local_pending)
{
 return dtfs_iget_common(sb, stat, false, has_local_pending);
}
static struct inode *dtfs_iget(struct super_block *sb, const struct dtfs_stat *stat)
{
 return dtfs_iget_common(sb, stat, false, false);
}
static struct inode *dtfs_iget_new(struct super_block *sb, const struct dtfs_stat *stat)
{
 return dtfs_iget_common(sb, stat, true, false);
}
static struct inode *dtfs_alloc_inode(struct super_block *sb)
{
 struct dtfs_sb *sbi=DTFS_SB(sb);
 struct dtfs_inode *di;
 int ret=dtfs_charge_admit(sbi,roundup_pow_of_two(sizeof(*di)), true);
 if(ret)return NULL;
 di=kzalloc(sizeof(*di),GFP_NOFS | __GFP_RETRY_MAYFAIL);
 if(!di){dtfs_unreserve(sbi,roundup_pow_of_two(sizeof(*di)));return NULL;}
 di->epoch=READ_ONCE(sbi->claim_epoch);   /* H18: instantiation epoch */
 atomic64_inc(&sbi->budget->inodes_live);
 refcount_inc(&sbi->budget->refs);di->budget=sbi->budget;
 inode_init_once(&di->vfs);mutex_init(&di->wb_lock);atomic64_set(&di->acl_charge,0);
 atomic64_set(&di->acl_access_charge, 0);
 atomic64_set(&di->acl_default_charge, 0);
 di->stale = false;
 di->async_err = 0;
 di->wb_cap_retries = 0;
 INIT_LIST_HEAD(&di->clean_lru_node);
 di->on_clean_lru = false;
 di->live_inodes_registered = false;
 di->last_touch_jiffies = jiffies;
 spin_lock_init(&di->mtime_lock);
 mutex_init(&di->ext_lock);
 xa_init(&di->ext_chunks);
 {
  u64 base = dtfs_alloc_write_gen_base(sbi);

  atomic64_set(&di->write_gen, (s64)base);
  di->write_gen_base = base;
 }
 xa_init(&di->stage_pages);
 atomic_set(&di->stage_inflight, 0);
 atomic_set(&di->stage_self, 0);
 atomic_set(&di->stage_no_cancel, 0);
 atomic_set(&di->wb_background, 0);
 atomic_set(&di->fresh_write_pending, 0);
 INIT_LIST_HEAD(&di->dirty_node);
 mutex_init(&di->dir_snap_lock);
 mutex_init(&di->digest_lock);
 INIT_DELAYED_WORK(&di->digest_work, dtfs_digest_work);
 INIT_LIST_HEAD(&di->dir_entries);
 INIT_LIST_HEAD(&di->local_xattrs);
 return &di->vfs;
}
static void dtfs_free_inode(struct inode *inode)
{
 struct dtfs_inode *di=DTFS_I(inode);
 struct dtfs_budget *budget=di->budget;
 /* UNSAFE teardown (P0 design 3.4): a residual page may still carry
  * page->private = this budget, so freeing the budget (or the inode it is
  * charged to) turns a later reclaim/unreserve into a use-after-free. Leak
  * the whole object consistently: the module is self-pinned and the node
  * must reboot. */
 if (atomic_read(&budget->unsafe) || atomic_read(&dtfs_unload_unsafe_global))
  return;
 /* RCU callback: inode->i_sb->s_fs_info may already be cleared by
  * put_super; only the inode's own budget reference is guaranteed alive.
  * G11 W5: the staging xarray is destroyed in ->evict_inode (process
  * context); a staged entry holds an inode reference, so it is empty by
  * then and xa_destroy must not run from this softirq context (lockdep:
  * inconsistent {SOFTIRQ-ON-W} -> {IN-SOFTIRQ-W} against the writeback
  * sites' xa_erase/xa_store). */
 atomic64_dec(&budget->inodes_live);
 atomic64_sub(roundup_pow_of_two(sizeof(*di))+atomic64_read(&di->acl_charge),&budget->used);
 dtfs_pool_release(roundup_pow_of_two(sizeof(*di))+atomic64_read(&di->acl_charge));
 dtfs_inode_free_local(di);
 kfree(di);
 dtfs_budget_put(budget);
}
static inline bool dtfs_inode_has_local_writes(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);

 return READ_ONCE(di->clientd_written) || di->wb_fh ||
        dtfs_stage_inode_active(inode) ||
        mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
        mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK);
}
static void dtfs_evict_inode(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 bool evict_dirty = mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY);
 bool evict_wb = mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK);
 /* The dirty list holds a reference, so an evicted inode must be clean. */
 if (evict_dirty) {
  atomic64_inc(&sbi->ev_evict_dirty);
  pr_warn_ratelimited("dtfs: EVICT dirty ino=%lu size=%lld icount=%d listed=%d wb_fh=%llu pin_fh=%llu\n",
                      inode->i_ino, (long long)i_size_read(inode),
                      atomic_read(&inode->i_count), di->dirty_listed,
                      (unsigned long long)di->wb_fh,
                      (unsigned long long)di->pin_fh);
 }
 if (evict_wb) {
  atomic64_inc(&sbi->ev_evict_wb);
  pr_warn_ratelimited("dtfs: EVICT writeback ino=%lu size=%lld icount=%d listed=%d\n",
                      inode->i_ino, (long long)i_size_read(inode),
                      atomic_read(&inode->i_count), di->dirty_listed);
 }
 WARN_ON_ONCE(evict_dirty);
 if (evict_dirty || evict_wb)
  dtfs_mark_unload_unsafe(sbi, evict_dirty ? "evict_dirty" : "evict_writeback",
                          inode->i_ino);
 dtfs_mtime_flush(inode, true);
 truncate_inode_pages_final(inode->i_mapping);
 /* G11 W5: staged entries hold an inode reference, so an evictable inode
  * has none; destroy the (empty) staging index here, in process context,
  * instead of in the RCU free callback. */
 xa_destroy(&di->stage_pages);
 /* B14: the directory name index can be vmalloc-backed (large directories),
  * so it must be released here in process context too -- kvfree from the
  * inode RCU callback would vfree() in softirq context for such tables. */
 kvfree(di->dir_hash);
 di->dir_hash = NULL;
 di->dir_hash_mask = 0;
 /* Feature 1: count a cached digest that dies with its inode. */
 if (READ_ONCE(di->digest_valid))
  atomic64_inc(&sbi->ev_digest_evict);
 /* B01 sparse-hole: the written-extent map is plain slab memory; free it in
  * process context for the same reason (it is never touched from RCU). */
 dtfs_ext_destroy(inode);
 /* P0-A fuse (design 2.3): after the final truncate the mapping must be
  * empty and carry neither tag. A residue means the dirty-list invariant or
  * the teardown order was broken upstream; the honest answer is the unload
  * gate (self-pin, reboot clears it), never a silent unload while a page
  * still points into the module. */
 if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
     inode->i_mapping->nrpages) {
  atomic64_inc(&sbi->ev_evict_residual);
  pr_err_ratelimited("dtfs: EVICT residual ino=%lu nrpages=%lu dirty=%d wb=%d listed=%d\n",
                     inode->i_ino, inode->i_mapping->nrpages,
                     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY),
                     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK),
                     di->dirty_listed);
  dtfs_mark_unload_unsafe(sbi, "evict_residual", inode->i_ino);
 }
 /* K-P0-2: best-effort asynchronous discard of unlink-while-open buffered
  * bytes in dtfs-clientd once the final open fd and dentry alias drop.
  * Never perform synchronous TCP I/O inside evict_inode (reclaim deadlock)
  * and never trigger on read-only pin_fh. */
 if (S_ISREG(inode->i_mode) && inode->i_nlink == 0 &&
     sbi->has_data_channel && !READ_ONCE(sbi->stopping) &&
     !READ_ONCE(di->data_discarded) &&
     (READ_ONCE(di->clientd_written) || di->wb_fh)) {
  WRITE_ONCE(di->data_discarded, true);
  dtfs_queue_discard(sbi, inode->i_ino);
 }
 if (di->wb_fh)
  dtfs_queue_close(inode, di->wb_fh);
 if (di->tmp_fh)
  dtfs_queue_close(inode, di->tmp_fh);
 if (di->pin_fh) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_pin_evicted);
  pr_debug("dtfs: pin ino=%lu closed on evict fh=%llu icount=%d\n",
           inode->i_ino, (unsigned long long)di->pin_fh,
           atomic_read(&inode->i_count));
  dtfs_queue_close(inode, di->pin_fh);
 }
 if (di->read_fh) {
  dtfs_queue_close(inode, di->read_fh);
  di->read_fh = 0;
  di->read_fh_refs = 0;
 }
 dtfs_clean_lru_del(inode);
 if (di->live_inodes_registered) {
  xa_erase(&sbi->live_inodes, inode->i_ino);
  di->live_inodes_registered = false;
 }
 clear_inode(inode);
}
static int dtfs_dentry_init(struct dentry *dentry)
{
 struct dtfs_sb *sbi = DTFS_SB(dentry->d_sb);

 if (sbi)
  atomic64_inc(&sbi->cached_dentries);
 return 0;
}
static void dtfs_dentry_release(struct dentry *dentry)
{
 struct dtfs_sb *sbi = dentry->d_sb ? DTFS_SB(dentry->d_sb) : NULL;

 if (sbi)
  dtfs_atomic64_clamp_sub(&sbi->cached_dentries, 1, false);
}
static int dtfs_dentry_delete(const struct dentry *dentry)
{
 struct dtfs_sb *sbi = DTFS_SB(dentry->d_sb);
 struct inode *inode;
 u64 max_inodes, max_dentries;

 if (d_really_is_negative(dentry))
  return 1;
 inode = d_inode(dentry);
 if (!inode)
  return 1;
 /* Keep positive directory dentries unless massively over dentry hard cap. */
 if (S_ISDIR(inode->i_mode))
  return 0;
 /* Enforce hard cached inode / dentry ceilings immediately on final dput for
  * clean unopened files so 50M-file walks stay O(cap) in RAM. */
 max_inodes = READ_ONCE(sbi->max_cached_inodes);
 max_dentries = READ_ONCE(sbi->max_cached_dentries);
 if ((max_inodes && sbi->budget &&
      (u64)max_t(s64, atomic64_read(&sbi->budget->inodes_live), 0) > max_inodes) ||
     (max_dentries &&
      (u64)max_t(s64, atomic64_read(&sbi->cached_dentries), 0) > max_dentries)) {
  struct dtfs_inode *di = DTFS_I(inode);

  if (atomic_read(&di->open_refs) == 0 && !di->dirty_listed &&
      !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
      !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
   return 1;
 }
 if (time_before(jiffies,
                 READ_ONCE(dentry->d_time) +
                 msecs_to_jiffies(clamp_t(uint,
                      READ_ONCE(dtfs_dentry_grace_ms), 0U, 600000U))))
  return 0;
 return atomic64_read(&sbi->budget->used) > sbi->cache_bytes - sbi->cache_bytes/10;
}
static int dtfs_dentry_revalidate(struct dentry *dentry, unsigned int flags)
{
 struct dtfs_sb *sbi = DTFS_SB(dentry->d_sb);
 struct dentry *parent;
 struct inode *inode;
 struct dtfs_stat stat;
 char name[NAME_MAX];
 unsigned int name_len;
 size_t len;
 bool content_changed = false;
 int ret;
 if(IS_ROOT(dentry))return 1;
 /* 独占 claim = 本挂载是唯一写入者：dcache 即权威，后续变更都经由本挂载
  * 的 create/unlink/rename 更新 dentry，无需按名回源验证（speed mode）。
  * After a server restart moves claim_epoch, fall through once per old-epoch
  * dentry to verify it against the restarted server: missing pre-crash
  * phantom entries are evicted (return 0), while verified clean unopened
  * entries advance to the current epoch so subsequent lookups return to O(1).
  * When recalled to shared coherence mode (coherence_shared), single-writer
  * dcache authority is suspended immediately. */
 if (dtfs_is_single_writer(sbi)) {
  struct inode *rinode = d_inode_rcu(dentry);
  u64 cur_epoch = READ_ONCE(sbi->claim_epoch);

  if (rinode) {
   if (READ_ONCE(DTFS_I(rinode)->epoch) == cur_epoch &&
       !READ_ONCE(DTFS_I(rinode)->stale))
    return 1;
  } else if (time_after_eq(READ_ONCE(dentry->d_time),
                           READ_ONCE(sbi->claim_epoch_jiffies))) {
   return 1;
  }
 }
 /* An unhashed dentry has no directory entry to validate: overlayfs keeps
  * the O_TMPFILE dentry of a copy-up as its real upper and revalidates it by
  * name through us.  A name lookup there would return ENOENT, and overlayfs
  * maps a 0 return to -ESTALE on the next lookup of the merged file.  The
  * inode is referenced directly, so the dentry stays valid. */
 if (d_unhashed(dentry))
  return 1;
 /* v0.3 P0-2: in shared mode (!dtfs_is_single_writer), meta_ttl is 0 so an
  * atomic S3 publish_stage inode swap or remote unlink is seen immediately
  * instead of serving a stale zombie inode for DTFS_COMPAT_META_TTL (2s). */
 if (dtfs_is_single_writer(sbi) &&
     time_before(jiffies, READ_ONCE(dentry->d_time) + READ_ONCE(sbi->meta_ttl)))
  return 1;
 if(flags & LOOKUP_RCU)return -ECHILD;
 parent=dget_parent(dentry);
 spin_lock(&dentry->d_lock);
 if(dentry->d_parent!=parent || !d_inode(dentry) || dentry->d_name.len>NAME_MAX){
  spin_unlock(&dentry->d_lock);dput(parent);return 0;
 }
 inode=d_inode(dentry);
 name_len=dentry->d_name.len;memcpy(name,dentry->d_name.name,name_len);
 spin_unlock(&dentry->d_lock);
 /* Take the inode reference outside d_lock: igrab() locks inode->i_lock and
  * VFS instantiates inodes in the opposite order (d_instantiate ->
  * __d_instantiate takes i_lock then d_lock), so igrab under d_lock is an
  * ABBA cycle (lockdep: dtfs_dentry_revalidate vs d_make_root).  The dentry
  * is referenced by our caller and inode memory is RCU-freed, so
  * d_inode_rcu() + igrab() under rcu_read_lock() are safe; a rename/delete
  * racing this window makes the recheck fail and the dentry is reused
  * (return 0), same as for a lost inode before. */
 rcu_read_lock();
 if (d_inode_rcu(dentry) != inode)
  inode = NULL;
 else
  inode = igrab(inode);
 rcu_read_unlock();
 if(!inode){dput(parent);return 0;}
 ret=dtfs_rpc(dentry->d_sb,DTFS_LOOKUP,d_inode(parent)->i_ino,0,0,0,0,
              name,name_len,&stat,sizeof(stat),&len);
 if(ret==-ENOENT){ret=0;goto out;}
 if(ret)goto out;
 if(len!=sizeof(stat)){ret=-EPROTO;goto out;}
 spin_lock(&dentry->d_lock);
 if(dentry->d_parent!=parent || d_inode(dentry)!=inode || dentry->d_name.len!=name_len ||
    memcmp(dentry->d_name.name,name,name_len))ret=0;
 else ret=1;
 spin_unlock(&dentry->d_lock);
 if(!ret || be64_to_cpu(stat.ino)!=inode->i_ino){ret=0;goto out;}
 if (!mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
     !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
  bool has_local_pending = dtfs_reconcile_live_pending_size(
      DTFS_SB(dentry->d_sb), inode, &stat, NULL, false, NULL);
  ret = dtfs_apply_stat_ext(inode, &stat, 0, false, has_local_pending,
                            has_local_pending ? NULL : &content_changed);
  if (ret)
   goto out;
 }
 if (content_changed)
  dtfs_invalidate_remote_content(inode, false);
 {
  struct dtfs_sb *rsbi = DTFS_SB(dentry->d_sb);
  struct dtfs_inode *rdi = DTFS_I(inode);
  u64 cur_epoch = READ_ONCE(rsbi->claim_epoch);

  /* Advance verified clean unopened inodes (and directories) to cur_epoch
   * after a server restart; keep already-open or dirty/writeback file inodes
   * pinned to their pre-restart epoch so H18/H20 fencing stays intact. */
  if (READ_ONCE(rdi->epoch) != cur_epoch &&
      (S_ISDIR(inode->i_mode) ||
       (!atomic_read(&rdi->open_refs) &&
        !inode->i_mapping->nrpages &&
        !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
        !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))))
   WRITE_ONCE(rdi->epoch, cur_epoch);
 }
 WRITE_ONCE(dentry->d_time,jiffies);ret=1;
out:
 iput(inode);dput(parent);return ret;
}
static const struct dentry_operations dtfs_dentry_ops={
 .d_init=dtfs_dentry_init,.d_release=dtfs_dentry_release,
 .d_delete=dtfs_dentry_delete,.d_revalidate=dtfs_dentry_revalidate,
};
static int dtfs_lookup_batch_rpc(struct dtfs_sb *sbi, u64 dir_ino,
                                 const unsigned char *name, u32 len,
                                 struct dtfs_stat *stat, bool inflight_held);
static bool dtfs_lookup_cohort_ok(struct dtfs_sb *sbi)
{
 return READ_ONCE(dtfs_lookup_batch_param) && sbi->caps_done &&
        (sbi->caps_granted & DTFS_CAP_LOOKUP_BATCH) &&
        dtfs_is_single_writer(sbi) &&
        READ_ONCE(sbi->lookup_initialized) && !READ_ONCE(sbi->stopping);
}
static struct dentry *dtfs_lookup(struct inode *dir, struct dentry *dentry, unsigned int flags)
{
 struct dtfs_stat stat;
 struct inode *inode;
 size_t len;
 int ret;
 if (dentry->d_name.len > NAME_MAX)
  return ERR_PTR(-ENAMETOOLONG);
 if (dtfs_journal_ok(DTFS_SB(dir->i_sb)))
  return dtfs_lookup_local(dir, dentry);
 {
  struct dtfs_sb *sbi = DTFS_SB(dir->i_sb);
  bool cohort = false;

  /* Serial lookups stay inline (the cohort hop and grace are pure overhead
   * on apt/dpkg chains: ~110us per single-item batch in the A4 probe).
   * Only when another lookup is already in flight does this one join the
   * cohort so the pair (or burst) rides one LOOKUP_BATCH(40) frame. */
  if (dtfs_lookup_cohort_ok(sbi)) {
   if (atomic_inc_return(&sbi->lookup_inflight) > 1)
    cohort = true;
   if (cohort) {
    ret = dtfs_lookup_batch_rpc(sbi, dir->i_ino, dentry->d_name.name,
                                dentry->d_name.len, &stat, true);
    len = sizeof(stat);
   } else {
    /* Hold the inflight reference across the inline RPC too: that is the
     * signal a follower uses to decide it should not go inline.  Releasing
     * it here would hide every concurrent pair (the merged7 fan-out joined
     * only 9 of ~2000 overlapping lookups). */
    ret = dtfs_rpc(dir->i_sb, DTFS_LOOKUP, dir->i_ino, 0, 0, 0, 0,
                   dentry->d_name.name, dentry->d_name.len, &stat,
                   sizeof(stat), &len);
    atomic_dec(&sbi->lookup_inflight);
   }
  } else {
   ret = dtfs_rpc(dir->i_sb, DTFS_LOOKUP, dir->i_ino, 0, 0, 0, 0,
                  dentry->d_name.name, dentry->d_name.len, &stat,
                  sizeof(stat), &len);
  }
 }
 if (ret == -ENOENT) {
  dentry->d_time=jiffies;
  d_add(dentry, NULL);
  return NULL;
 }
 if (ret)
  return ERR_PTR(ret);
 if (len != sizeof(stat))
  return ERR_PTR(-EPROTO);
 {
  bool has_local_pending = false;

  ret = dtfs_reconcile_post_lookup_stat(dir->i_sb, &stat, true,
                                        &has_local_pending);
  if (ret)
   return ERR_PTR(ret);
  inode = dtfs_iget_pending(dir->i_sb, &stat, has_local_pending);
 }
 if (IS_ERR(inode))
  return ERR_CAST(inode);
 dentry->d_time=jiffies;
 {
  struct dentry *alias = d_splice_alias(inode, dentry);

  dtfs_rdp_schedule(dentry->d_parent);
  return alias;
 }
}
static int dtfs_create_mode(struct inode *dir, umode_t *mode)
{
 struct posix_acl *default_acl=NULL,*acl=NULL;
 int ret=posix_acl_create(dir,mode,&default_acl,&acl);
 posix_acl_release(default_acl);posix_acl_release(acl);
 return ret;
}
/* Speed mode (fsync=memory on an exclusive-claim mount): this client is the
 * only writer, so directory nlink/timestamp bookkeeping is maintained locally
 * instead of paying a GETATTR round trip after every create/remove/link.  The
 * server's authoritative stat is refreshed by the normal VFS paths. */
/* Cache-first mode (user directive 2026-11-12): exclusive claim + fsync=memory
 * mounts treat the client cache as the working store.  fsync/close/syncfs are
 * LOCAL barriers only -- dirty data drains to the server asynchronously and
 * only cache-budget pressure (or umount) waits for the server.  A client
 * power loss may therefore drop recent writes; async consistency within the
 * mount is guaranteed by the page cache. */
static bool dtfs_cache_first(struct dtfs_sb *sbi)
{
 return sbi->fsync_memory && dtfs_is_single_writer(sbi);
}
static bool dtfs_local_dir_fastpath(struct dtfs_sb *sbi)
{
 /* Exclusive claim (not recalled to shared) = this mount is the only writer,
  * so directory and inode timestamps are authoritative locally; saves a
  * GETATTR RPC per create/lookup/unlink/rename. */
 return dtfs_is_single_writer(sbi);
}
static void dtfs_touch_inode_local(struct inode *inode)
{
 inode_set_ctime_to_ts(inode, current_time(inode));
}
/* Directory prefetch: the first cold lookup inside a directory fetches the
 * directory's (bounded) listing once -- the server's READDIR already carries
 * a full stat per entry -- and instantiates the child dentries, so the
 * remaining lookups in that directory hit dcache instead of paying one RPC
 * each.  Cold docker builds resolve ~40k paths, nearly all first-touch
 * inside a few thousand directories; this is the op-count lever from
 * todo/a23-lookup-prefetch-design.md. */
#define DTFS_RDP_BYTES 262144U
struct dtfs_rdp_item {
 struct list_head node;
 struct dentry *dentry;   /* parent, referenced */
};
static void dtfs_rdp_fill(struct dtfs_sb *sbi, struct dentry *parent)
{
 struct inode *dir = d_inode(parent);
 struct dtfs_slot *slot;
 size_t len, at;
 u32 count, i;
 int ret;
 if (!dir || !S_ISDIR(dir->i_mode))
  return;
 inode_lock(dir);
 slot = dtfs_begin(sbi->sb);
 if (IS_ERR(slot)) {
  inode_unlock(dir);
  return;
 }
 if (READ_ONCE(sbi->rdp_stop)) {
  dtfs_slot_put(sbi, slot);
  inode_unlock(dir);
  return;
 }
 ret = dtfs_exchange(sbi, slot, DTFS_READDIR, dir->i_ino, 0, 0,
                     DTFS_RDP_BYTES, 0, 0, &len);
 if (!ret && len >= 4) {
  count = get_unaligned_be32(slot->buffer);
  at = 4;
  for (i = 0; i < count; i++) {
   if (READ_ONCE(sbi->rdp_stop))
    break;
   struct dtfs_stat *stat;
   struct inode *inode;
   struct dentry *child;
   struct qstr this;
   u32 namelen;
   const char *name;

   if (len - at < 4 + sizeof(*stat))
    break;
   namelen = get_unaligned_be32(slot->buffer + at);
   at += 4;
   stat = (struct dtfs_stat *)(slot->buffer + at);
   at += sizeof(*stat);
   if (!namelen || namelen > NAME_MAX || namelen > len - at)
    break;
   name = slot->buffer + at;
   at += namelen;
   if (memchr(name, 0, namelen) || memchr(name, '/', namelen))
    break;
   this = (struct qstr)QSTR_INIT(name, namelen);
   this.hash = full_name_hash(parent, name, namelen);
   {
    struct dentry *existing = d_lookup(parent, &this);

    if (existing) {
     /* The dcache is authoritative here (exclusive claim): anything
      * present, positive or negative, stays as it is.  d_lookup
      * returns a referenced dentry. */
     dput(existing);
     atomic64_inc(&sbi->ev_rdp_skipped);
     continue;
    }
   }
   {
    struct inode *cached = ilookup(sbi->sb, be64_to_cpu(stat->ino));

    if (cached) {
     /* Already instantiated: the READDIR stat could predate queued local
      * attribute changes, so never re-apply it here. */
     iput(cached);
     atomic64_inc(&sbi->ev_rdp_skipped);
     continue;
    }
   }
   {
    struct dtfs_stat rdp_stat = *stat;
    bool has_local_pending = false;

    if (dtfs_reconcile_post_lookup_stat(sbi->sb, &rdp_stat, false,
                                        &has_local_pending)) {
     atomic64_inc(&sbi->ev_rdp_skipped);
     continue;
    }
    inode = dtfs_iget_pending(sbi->sb, &rdp_stat, has_local_pending);
   }
   if (IS_ERR(inode)) {
    /* Budget-denied or malformed entry: leave it to a normal lookup. */
    atomic64_inc(&sbi->ev_rdp_skipped);
    continue;
   }
   child = d_alloc(parent, &this);
   if (!child) {
    iput(inode);
    atomic64_inc(&sbi->ev_rdp_skipped);
    continue;
   }
   d_add(child, inode);
   /* d_add leaves the dentry hashed in the dcache; the reference from
    * d_alloc() is ours and must be dropped or the entry stays "in use"
    * until unmount (BUG at umount_check in the VM gate). */
   dput(child);
   atomic64_inc(&sbi->ev_rdp_inodes);
  }
 }
 dtfs_slot_put(sbi, slot);
 inode_unlock(dir);
 atomic64_inc(&sbi->ev_rdp_requests);
}
static void dtfs_rdp_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(work, struct dtfs_sb, rdp_work);
 struct dtfs_rdp_item *item;
 unsigned long deadline = jiffies + DTFS_TIMEOUT;
 LIST_HEAD(local);

 spin_lock(&sbi->rdp_lock);
 list_splice_init(&sbi->rdp_queue, &local);
 spin_unlock(&sbi->rdp_lock);
 while (!list_empty(&local)) {
  item = list_first_entry(&local, struct dtfs_rdp_item, node);
  list_del(&item->node);
  /* kill_sb latches rdp_stop BEFORE cancel_work_sync: without this check
   * the worker would still issue one READDIR per queued directory against
   * a dead/paused transport (each up to a full RPC deadline), and the
   * unmount would join behind the whole list.  The run deadline bounds the
   * same shape outside teardown; both are advisory (normal lookups fall
   * back), so a skipped item is only counted. */
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->rdp_stop) ||
      time_after_eq(jiffies, deadline))
   atomic64_inc(&sbi->ev_rdp_skipped);
  else
   dtfs_rdp_fill(sbi, item->dentry);
  dput(item->dentry);
  kfree(item);
 }
}
/* Queue one prefetch for @parent (the directory holding the just-looked-up
 * child).  Runs from ->lookup/->atomic_open; only the first cold lookup per
 * directory enqueues, so the added cost is one work item per directory. */
static void dtfs_rdp_schedule(struct dentry *parent)
{
 struct dtfs_sb *sbi;
 struct dtfs_inode *di;
 struct dtfs_rdp_item *item;

 if (!parent || !d_inode(parent) || !S_ISDIR(d_inode(parent)->i_mode))
  return;
 sbi = DTFS_SB(parent->d_sb);
 if (!sbi->rdp_initialized || READ_ONCE(sbi->stopping) ||
     READ_ONCE(sbi->rdp_stop) || !dtfs_local_dir_fastpath(sbi))
  return;
 di = DTFS_I(d_inode(parent));
 if (xchg(&di->dir_prefetched, true))
  return;
 item = kmalloc(sizeof(*item), GFP_ATOMIC);
 if (!item)
  return;
 item->dentry = dget(parent);
 spin_lock(&sbi->rdp_lock);
 list_add_tail(&item->node, &sbi->rdp_queue);
 spin_unlock(&sbi->rdp_lock);
 queue_work(system_unbound_wq, &sbi->rdp_work);
}
static void dtfs_rdp_drain(struct dtfs_sb *sbi)
{
 struct dtfs_rdp_item *item, *tmp;
 LIST_HEAD(local);

 spin_lock(&sbi->rdp_lock);
 list_splice_init(&sbi->rdp_queue, &local);
 spin_unlock(&sbi->rdp_lock);
 list_for_each_entry_safe(item, tmp, &local, node) {
  list_del(&item->node);
  dput(item->dentry);
  kfree(item);
 }
}
/* ---------------------------------------------------------------------------
 * Mount prefetch (PF-4 stage 2, prd/mount-prefetch.md §7).
 *
 * One worker walks the server-side snapshot (DTFS_MOUNT_PREFETCH, op 44) in
 * bounded chunks: whole directory records are applied to the dcache under
 * the same rules as dtfs_rdp_fill, then hot-file metadata is warmed through
 * the ordinary readahead path after an (ino, size, mtime) version check.
 * Blob bytes never travel inside the prefetch op itself.  Advisory
 * throughout: a missing capability (kernel dtfs_srv.ko answers ENOSYS),
 * transport error, malformed frame or teardown stops the walk; mount(2)
 * waits at most prefetch_wait_ms for the directory phase.
 * ------------------------------------------------------------------------- */
struct dtfs_prefetch_hot {
 u64 ino, size, mtime_ns;
 u32 recent;
};
static void dtfs_prefetch_meta_done(struct dtfs_sb *sbi)
{
 if (!READ_ONCE(sbi->prefetch_meta_done)) {
  WRITE_ONCE(sbi->prefetch_meta_done, true);
  wake_up_all(&sbi->prefetch_wait);
 }
}
/* Apply one directory record (n_entries x {dtfs_stat; be16 len; name}) to the
 * dcache.  Never overrides what the namespace path already built: existing
 * dentries (positive or negative) and instantiated inodes stay as they are,
 * so a prefetched snapshot can only save lookups, never change an answer. */
static void dtfs_prefetch_apply_dir(struct dtfs_sb *sbi, u64 dir_ino,
                                    const char *buf, size_t len, u32 n_entries)
{
 struct inode *dir = ilookup(sbi->sb, dir_ino);
 struct dentry *parent;
 size_t at = 0;
 u32 i;

 if (!dir) {
  /* The directory inode itself is not materialized (truncated away or
   * evicted): the client pays a normal lookup for its children. */
  atomic64_inc(&sbi->ev_prefetch_skipped);
  return;
 }
 if (!S_ISDIR(dir->i_mode)) {
  iput(dir);
  return;
 }
 parent = d_find_alias(dir);
 if (!parent) {
  iput(dir);
  atomic64_inc(&sbi->ev_prefetch_skipped);
  return;
 }
 inode_lock(dir);
 for (i = 0; i < n_entries; i++) {
  const struct dtfs_stat *stat;
  struct inode *inode, *cached;
  struct dentry *child, *existing;
  struct qstr this;
  u32 namelen;
  const char *name;

  if (len - at < sizeof(*stat) + 2)
   break;
  stat = (const struct dtfs_stat *)(buf + at);
  at += sizeof(*stat);
  namelen = get_unaligned_be16(buf + at);
  at += 2;
  if (!namelen || namelen > NAME_MAX || namelen > len - at)
   break;
  name = buf + at;
  at += namelen;
  if (memchr(name, 0, namelen) || memchr(name, '/', namelen))
   break;
  this = (struct qstr)QSTR_INIT(name, namelen);
  this.hash = full_name_hash(parent, name, namelen);
  existing = d_lookup(parent, &this);
  if (existing) {
   /* The dcache is authoritative here: anything present, positive or
    * negative, stays as it is. */
   dput(existing);
   atomic64_inc(&sbi->ev_prefetch_skipped);
   continue;
  }
  cached = ilookup(sbi->sb, be64_to_cpu(stat->ino));
  if (cached) {
   /* Already instantiated: the record could predate queued local
    * attribute changes, so never re-apply it here. */
   iput(cached);
   atomic64_inc(&sbi->ev_prefetch_skipped);
   continue;
  }
  {
   struct dtfs_stat pf_stat = *stat;
   bool has_local_pending = false;

   if (dtfs_reconcile_post_lookup_stat(sbi->sb, &pf_stat, false,
                                       &has_local_pending)) {
    atomic64_inc(&sbi->ev_prefetch_skipped);
    continue;
   }
   inode = dtfs_iget_pending(sbi->sb, &pf_stat, has_local_pending);
  }
  if (IS_ERR(inode)) {
   /* Budget-denied or malformed entry: leave it to a normal lookup. */
   atomic64_inc(&sbi->ev_prefetch_skipped);
   continue;
  }
  child = d_alloc(parent, &this);
  if (!child) {
   iput(inode);
   atomic64_inc(&sbi->ev_prefetch_skipped);
   continue;
  }
  /* Freshness: the injected dentry starts its normal revalidation clock
   * now.  On a shared mount that bounds the snapshot to the compat TTL
   * (DTFS_COMPAT_META_TTL = 2 s); on an exclusive claim the dcache is
   * authoritative anyway (dtfs_dentry_revalidate). */
  child->d_time = jiffies;
  d_add(child, inode);
  /* d_add leaves the dentry hashed in the dcache; the reference from
   * d_alloc() is ours and must be dropped. */
  dput(child);
  atomic64_inc(&sbi->ev_prefetch_entries);
 }
 inode_unlock(dir);
 dput(parent);
 iput(dir);
}
/* One walk must never outlive its total budget or the mount: both latches
 * are visible to every loop boundary below. */
static bool dtfs_prefetch_stopped(struct dtfs_sb *sbi)
{
 return READ_ONCE(sbi->stopping) || READ_ONCE(sbi->prefetch_stop);
}
static unsigned long dtfs_prefetch_budget_deadline(void)
{
 u32 ms = clamp_t(u32, READ_ONCE(dtfs_prefetch_budget_ms),
                  DTFS_PREFETCH_BUDGET_MS_MIN, DTFS_PREFETCH_BUDGET_MS_MAX);

 return jiffies + msecs_to_jiffies(ms);
}
/* Warm one hot file through the ordinary readahead path once its version
 * matches the record.  An (ino, size, mtime) mismatch means a local write or
 * a newer remote version: skip -- the next read must see fresh data anyway.
 * Returns false when the walk was cut short by the stop latch or the total
 * budget (the caller stops the whole walk); a skipped file is not an
 * interruption. */
static bool dtfs_prefetch_warm(struct dtfs_sb *sbi,
                               const struct dtfs_prefetch_hot *hot,
                               unsigned long deadline)
{
 struct inode *inode = ilookup(sbi->sb, hot->ino);
 struct timespec64 mtime;
 struct file_ra_state ra;
 unsigned long pages, index;
 u64 warmed = 0;
 bool complete = true;

 if (!inode) {
  /* Nobody has opened it in this mount yet: nothing to warm. */
  atomic64_inc(&sbi->ev_prefetch_skipped);
  return true;
 }
 if (!S_ISREG(inode->i_mode) || !hot->size ||
     i_size_read(inode) != hot->size) {
  iput(inode);
  atomic64_inc(&sbi->ev_prefetch_skipped);
  return true;
 }
 mtime = inode_get_mtime(inode);
 if (timespec64_to_ns(&mtime) != (s64)hot->mtime_ns) {
  iput(inode);
  atomic64_inc(&sbi->ev_prefetch_skipped);
  return true;
 }
 pages = (hot->size + PAGE_SIZE - 1) >> PAGE_SHIFT;
 memset(&ra, 0, sizeof(ra));
 ra.ra_pages = DTFS_PREFETCH_RA_WINDOW;
 /* QA-001 B13-C5: page_cache_sync_readahead() runs the RA callback in THIS
  * task, and dtfs_readahead() issues the window READ inline.  Mark the task
  * for the duration so those frames carry DTFS_READ_FLAG_NOHEAT (the server
  * skips hot accounting); a concurrent application read runs in another
  * task and stays counted. */
 WRITE_ONCE(sbi->prefetch_warm_task, current);
 for (index = 0; index < pages; index += DTFS_PREFETCH_RA_WINDOW) {
  unsigned long want = min(pages - index, DTFS_PREFETCH_RA_WINDOW);

  /* Checked before every window: one window can block for a full RPC
   * deadline on a paused transport, and the whole hot set must not
   * multiply that by its file count. */
  if (dtfs_prefetch_stopped(sbi) || time_after_eq(jiffies, deadline)) {
   complete = false;
   break;
  }
  page_cache_sync_readahead(inode->i_mapping, &ra, NULL, index, want);
  warmed += want;
 }
 WRITE_ONCE(sbi->prefetch_warm_task, NULL);
 iput(inode);
 atomic64_add(warmed, &sbi->ev_prefetch_pages);
 return complete;
}
static void dtfs_prefetch_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(work, struct dtfs_sb, prefetch_work);
 struct dtfs_prefetch_hot hot;
 unsigned long deadline;
 u64 cursor = 0;
 unsigned int chunk;
 bool failed = false;
 bool aborted = false;

 if (dtfs_prefetch_stopped(sbi)) {
  aborted = true;
  goto done;
 }
 if (!sbi->caps_done || !(sbi->caps_granted & DTFS_CAP_MOUNT_PREFETCH)) {
  /* Kernel dtfs_srv.ko (and pre-PF-4 user-space servers) do not grant the
   * capability: the prefetch stays dormant and costs zero ops. */
  atomic64_inc(&sbi->ev_prefetch_degraded);
  goto out;
 }
 deadline = dtfs_prefetch_budget_deadline();
 for (chunk = 0; chunk < DTFS_PREFETCH_MAX_CHUNKS; chunk++) {
  struct dtfs_slot *slot;
  size_t len = 0, at;
  u32 rflags, n_dirs, n_hot, i;
  u64 cursor_next;
  char *buf;
  int ret;

  if (dtfs_prefetch_stopped(sbi) || time_after_eq(jiffies, deadline)) {
   aborted = true;
   goto done;
  }
  slot = dtfs_begin_op(sbi->sb, DTFS_MOUNT_PREFETCH, jiffies + DTFS_TIMEOUT);
  if (IS_ERR(slot)) {
   failed = true;
   break;
  }
  if (dtfs_prefetch_stopped(sbi)) {
   dtfs_slot_put(sbi, slot);
   aborted = true;
   goto done;
  }
  /* Input and reply share the slot buffer (one frame, bounded by
   * DTFS_MAX_PAYLOAD; the server caps a chunk well below it). */
  put_unaligned_be64(cursor, slot->buffer);
  put_unaligned_be32(1U, slot->buffer + 8); /* bit0: want hot-file metas */
  put_unaligned_be32((u32)sbi->prefetch_max_dirs, slot->buffer + 12);
  put_unaligned_be32((u32)sbi->prefetch_max_entries, slot->buffer + 16);
  put_unaligned_be32((u32)sbi->prefetch_max_meta_bytes, slot->buffer + 20);
  put_unaligned_be32(sbi->prefetch_frame_bytes, slot->buffer + 24);
  put_unaligned_be32((u32)sbi->prefetch_max_files, slot->buffer + 28);
  put_unaligned_be32((u32)sbi->prefetch_max_file_bytes, slot->buffer + 32);
  put_unaligned_be32(sbi->prefetch_min_recent_reads, slot->buffer + 36);
  put_unaligned_be64(sbi->prefetch_max_blob_bytes, slot->buffer + 40);
  atomic64_inc(&sbi->ev_prefetch_rpc);
  ret = dtfs_exchange(sbi, slot, DTFS_MOUNT_PREFETCH, sbi->root_ino, 0, 0, 0, 0,
                      DTFS_PREFETCH_REQ_BYTES, &len);
  if (dtfs_op_unsupported(ret)) {
   /* Capability raced away (server restarted on an older build): skip. */
   dtfs_slot_put(sbi, slot);
   atomic64_inc(&sbi->ev_prefetch_degraded);
   goto out;
  }
  if (ret) {
   dtfs_slot_put(sbi, slot);
   failed = true;
   break;
  }
  buf = slot->buffer;
  if (len < 24) {
   atomic64_inc(&sbi->ev_prefetch_short);
   failed = true;
   dtfs_slot_put(sbi, slot);
   break;
  }
  cursor_next = get_unaligned_be64(buf);
  rflags = get_unaligned_be32(buf + 16);
  n_dirs = get_unaligned_be32(buf + 20);
  at = 24;
  /* A broken frame keeps only the strict contiguous prefix already
   * applied; anything after the first malformed record is dropped. */
  for (i = 0; i < n_dirs; i++) {
   u64 dir_ino;
   u32 dflags, n_entries, k;
   size_t rec_start;

   if (len - at < 16) {
    atomic64_inc(&sbi->ev_prefetch_short);
    failed = true;
    goto parsed;
   }
   dir_ino = get_unaligned_be64(buf + at);
   dflags = get_unaligned_be32(buf + at + 8);
   n_entries = get_unaligned_be32(buf + at + 12);
   at += 16;
   rec_start = at;
   for (k = 0; k < n_entries; k++) {
    u32 namelen;

    if (len - at < sizeof(struct dtfs_stat) + 2)
     break;
    at += sizeof(struct dtfs_stat);
    namelen = get_unaligned_be16(buf + at);
    at += 2;
    if (!namelen || namelen > NAME_MAX || namelen > len - at)
     break;
    at += namelen;
   }
   if (k != n_entries) {
    atomic64_inc(&sbi->ev_prefetch_short);
    failed = true;
    goto parsed;
   }
   if (dflags & 1) {
    /* PRD §3: a truncated directory record must be discarded -- never
     * seed the dcache from a partial listing.  Missing children simply
     * fall back to normal lookups. */
    atomic64_inc(&sbi->ev_prefetch_skipped);
    continue;
   }
   dtfs_prefetch_apply_dir(sbi, dir_ino, buf + rec_start, at - rec_start,
                           n_entries);
   atomic64_inc(&sbi->ev_prefetch_dirs);
  }
  /* Release mount(2) before any hot-file warming in this chunk: the dir
   * phase is what makes the fresh mount usable. */
  if (rflags & 4)
   dtfs_prefetch_meta_done(sbi);
  if (len - at < 4) {
   atomic64_inc(&sbi->ev_prefetch_short);
   failed = true;
   goto parsed;
  }
  n_hot = get_unaligned_be32(buf + at);
  at += 4;
  for (i = 0; i < n_hot; i++) {
   if (len - at < 28) {
    atomic64_inc(&sbi->ev_prefetch_short);
    failed = true;
    goto parsed;
   }
   hot.ino = get_unaligned_be64(buf + at);
   hot.size = get_unaligned_be64(buf + at + 8);
   hot.mtime_ns = get_unaligned_be64(buf + at + 16);
   hot.recent = get_unaligned_be32(buf + at + 24);
   at += 28;
   /* Deadline/latch check before every hot file: the warm of one file is
    * up to its whole page count of window RPCs, and a dead or paused
    * transport must not extend the walk (and the unmount join) over the
    * entire hot set. */
   if (dtfs_prefetch_stopped(sbi) || time_after_eq(jiffies, deadline)) {
    aborted = true;
    break;
   }
   if (!dtfs_prefetch_warm(sbi, &hot, deadline)) {
    aborted = true;
    break;
   }
  }
  if (at != len)
   atomic64_inc(&sbi->ev_prefetch_short);
parsed:
  dtfs_slot_put(sbi, slot);
  if (rflags & 4)
   dtfs_prefetch_meta_done(sbi);
  if (aborted || failed || (rflags & 1))
   break;
  if (!cursor_next) {
   /* The server must only omit "done" while a cursor follows. */
   atomic64_inc(&sbi->ev_prefetch_short);
   failed = true;
   break;
  }
  cursor = cursor_next;
 }
done:
 if (aborted) {
  /* The walk was cut short.  A teardown latch is a normal cancellation; a
   * budget stop is also a degraded (incomplete) walk. */
  atomic64_inc(&sbi->ev_prefetch_aborted);
  if (!dtfs_prefetch_stopped(sbi))
   atomic64_inc(&sbi->ev_prefetch_degraded);
 } else if (failed || chunk >= DTFS_PREFETCH_MAX_CHUNKS) {
  atomic64_inc(&sbi->ev_prefetch_degraded);
 }
out:
 /* mount(2) must never wait past its budget, whatever ended the walk. */
 dtfs_prefetch_meta_done(sbi);
}
static void dtfs_touch_dir_local(struct inode *dir, bool inc, bool dec)
{
 struct timespec64 now = current_time(dir);
 inode_set_mtime_to_ts(dir, now);
 inode_set_ctime_to_ts(dir, now);
 if (inc)
  inc_nlink(dir);
 if (dec)
  drop_nlink(dir);
}
/* Local-first kind code for the journal/CREATE wire (1 reg .. 7 blk). */
static u32 dtfs_local_kind(umode_t mode)
{
 switch (mode & S_IFMT) {
 case S_IFREG: return 1;
 case S_IFDIR: return 2;
 case S_IFLNK: return 3;
 case S_IFIFO: return 4;
 case S_IFSOCK: return 5;
 case S_IFCHR: return 6;
 case S_IFBLK: return 7;
 default: return 0;
 }
}
/* G11 W8 (B01 ACL): inherit the parent directory's default ACL on create.
 * posix_acl_create() reads ACL_TYPE_DEFAULT through ->get_acl (our local or
 * server xattr) and yields the child's access (and, for directories,
 * default) ACL plus the ACL-masked mode. */
static int dtfs_set_acl(struct mnt_idmap *idmap, struct dentry *dentry,
                        struct posix_acl *acl, int type);

/* Derive the access ACL a new child inherits.  posix_acl_create() has two
 * contracts in the wild:
 *  - vanilla Linux 6.8: @acl is the access ACL already masked against the
 *    create mode (directories additionally get the parent's default ACL in
 *    @def);
 *  - the Ubuntu 6.8.0-124 create-ACL backport observed on the B01 gate
 *    kernel: for a non-directory @acl is NULL and @def carries the parent's
 *    default ACL, so the access ACL has to be derived by the caller.
 * Both are normalized here: the source ACL is cloned (never mutate a cached
 * parent ACL) and masked against the create mode with the kernel's own
 * __posix_acl_create().  A zero return means the ACL is exactly equivalent
 * to the mode and must not be stored.  Returns a reference the caller owns,
 * or NULL. */
static struct posix_acl *dtfs_create_access_acl(struct posix_acl *acl,
                                                struct posix_acl *def,
                                                struct inode *inode,
                                                umode_t *mode)
{
 struct posix_acl *src;

 if (acl)
  src = acl;                       /* kernel hands us the only reference */
 else if (def && !S_ISDIR(inode->i_mode))
  src = posix_acl_clone(def, GFP_NOFS | __GFP_NORETRY);
 else
  return NULL;
 if (!src)
  return NULL;
 if (__posix_acl_create(&src, GFP_NOFS, mode) < 0)
  return NULL;                     /* src was released on failure */
 if (!src)
  return NULL;                     /* equivalent to the mode */
 return src;
}

static void dtfs_inherit_default_acl(struct mnt_idmap *idmap, struct inode *dir,
                                     struct dentry *dentry)
{
 struct inode *inode = d_inode(dentry);
 struct posix_acl *acl = NULL, *def = NULL;
 umode_t mode = inode ? inode->i_mode : 0;
 int ret;

 if (!inode)
  return;
 ret = posix_acl_create(dir, &mode, &acl, &def);
 if (ret)
  return;
 {
  struct posix_acl *acc = dtfs_create_access_acl(acl, def, inode, &mode);

  acl = NULL;                      /* ownership passed to / consumed by acc */
  if (acc) {
   if (!dtfs_set_acl(idmap, dentry, acc, ACL_TYPE_ACCESS))
    inode->i_mode = (inode->i_mode & S_IFMT) | (mode & 07777);
   posix_acl_release(acc);
  } else {
   /* No stored access ACL: the (possibly just now masked) mode carries
    * the permissions. */
   inode->i_mode = (inode->i_mode & S_IFMT) | (mode & 07777);
  }
  if (def) {
   if (S_ISDIR(inode->i_mode))
    dtfs_set_acl(idmap, dentry, def, ACL_TYPE_DEFAULT);
   posix_acl_release(def);
  }
 }
}

static int dtfs_create_common(struct inode *dir, struct dentry *dentry, umode_t mode,
 unsigned int opcode, dev_t dev)
{
 struct dtfs_stat stat;
 struct inode *inode;
 u64 owner = ((u64)from_kuid(&init_user_ns, current_fsuid()) << 32) |
              from_kgid(&init_user_ns, current_fsgid());
 size_t len;
 int ret;
 if (sb_rdonly(dir->i_sb))
  return -EROFS;
 ret = dtfs_acl_check_dentry(DTFS_SB(dir->i_sb), dentry, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 ret = dtfs_quota_check_inodes(DTFS_SB(dir->i_sb), 1);
 if (ret)
  return ret;
 if(opcode==DTFS_CREATE)mode|=S_IFREG;
 if(opcode==DTFS_MKDIR)mode|=S_IFDIR;
 ret=dtfs_create_mode(dir,&mode);if(ret)return ret;
 if (dtfs_journal_ok(DTFS_SB(dir->i_sb))) {
  u32 lkind = opcode == DTFS_MKDIR ? 2 :
              (opcode == DTFS_CREATE ? 1 : dtfs_local_kind(mode));

  if (!lkind)
   return -EOPNOTSUPP;
  return dtfs_local_new(dir, dentry, mode, lkind,
                        (u32)new_encode_dev(dev), NULL, 0);
 }
 ret = dtfs_rpc(dir->i_sb, opcode, dir->i_ino, 0, owner, new_encode_dev(dev), mode,
                dentry->d_name.name, dentry->d_name.len, &stat, sizeof(stat), &len);
 if (ret)
  return ret;
 if (len != sizeof(stat))
  return -EPROTO;
 inode = dtfs_iget(dir->i_sb, &stat);
 if (IS_ERR(inode))
  return PTR_ERR(inode);
 dentry->d_time=jiffies;
 d_instantiate(dentry, inode);
 /* B01 sparse-hole: a freshly created inode starts with no data at all, so
  * the written-extent map (still empty) is a complete description; SEEK
  * answers locally from here on. */
 DTFS_I(inode)->ext_authoritative = true;
 if (S_ISREG(inode->i_mode))
  atomic_set(&DTFS_I(inode)->fresh_write_pending, 1);
 if (dtfs_local_dir_fastpath(DTFS_SB(dir->i_sb)))
  dtfs_touch_dir_local(dir, opcode == DTFS_MKDIR, false);
 else
  dtfs_refresh(dir);
 return 0;
}
/* LOOKUP_OPEN(36): LOOKUP+OPEN in one RPC for an existing name.  The reply is
 * stat64+be64 fh.  Only regular files keep the returned handle: directory
 * fops carry no ->release, and symlinks/specials are rejected (or opened
 * without a data handle) by the VFS itself, so their fresh handle is closed
 * here and the normal VFS path continues. */
static int dtfs_lookup_open(struct inode *dir, struct dentry *dentry,
 struct file *file, unsigned int flags)
{
 struct dtfs_sb *sbi = DTFS_SB(dir->i_sb);
 u8 response[sizeof(struct dtfs_stat)+sizeof(__be64)];
 struct dtfs_stat *stat=(struct dtfs_stat *)response;
 struct dentry *alias;
 struct inode *inode;
 struct dtfs_file *df;
 size_t len;
 u64 fh=0;
 int ret;
 if (sb_rdonly(dir->i_sb) && (flags & (O_WRONLY | O_RDWR)))
  return -EROFS;
 ret = dtfs_acl_check_dentry(sbi, dentry,
                             (flags & (O_WRONLY | O_RDWR)) ?
                             (DTFS_ACL_PERM_READ | DTFS_ACL_PERM_WRITE) :
                             DTFS_ACL_PERM_READ);
 if (ret)
  return ret;
 ret=dtfs_charge_admit(sbi,sizeof(*df),false);
 if(ret)return ret;
 df=kzalloc(sizeof(*df),GFP_NOFS|__GFP_NORETRY);
 if(!df){dtfs_unreserve(sbi,sizeof(*df));return -ENOMEM;}
 ret=dtfs_rpc(dir->i_sb,DTFS_LOOKUP_OPEN,dir->i_ino,0,0,0,flags,
              dentry->d_name.name,dentry->d_name.len,response,sizeof(response),&len);
 if(ret==-ENOENT){
  /* Leave the same negative dentry the plain LOOKUP path would.  The
   * atomic_open contract requires returning through finish_no_open(): a
   * bare 0 leaves file->f_path.dentry at the VFS's DENTRY_NOT_SET sentinel
   * and lookup_open() turns that into -EIO (with a WARN), which broke every
   * open of a missing name (dockerd's engine-id probe). */
  dentry->d_time=jiffies;
  d_add(dentry,NULL);
  kfree(df);dtfs_unreserve(sbi,sizeof(*df));
  return finish_no_open(file,NULL);
 }
 if (ret) {
  atomic64_inc(&sbi->ev_lookup_open_err);
  pr_warn_ratelimited("dtfs: LOOKUP_OPEN dir=%lu name=%.*s err=%d\n",
                      dir->i_ino, (int)dentry->d_name.len,
                      dentry->d_name.name, ret);
  goto free_df;
 }
 if(len!=sizeof(response)){ret=-EPROTO;goto free_df;}
 fh=get_unaligned_be64(response+sizeof(*stat));
 if(!fh){ret=-EPROTO;goto free_df;}
 {
  bool has_local_pending = false;

  ret = dtfs_reconcile_post_lookup_stat(dir->i_sb, stat, true,
                                        &has_local_pending);
  if (ret)
   goto close_fh;
  inode = dtfs_iget_pending(dir->i_sb, stat, has_local_pending);
 }
 if(IS_ERR(inode)){ret=PTR_ERR(inode);goto close_fh;}
 dentry->d_time=jiffies;
 alias=d_splice_alias(inode,dentry);
 if(IS_ERR(alias)){ret=PTR_ERR(alias);goto close_fh;}
 if(alias)dentry=alias;
 inode=d_inode(dentry);
 if(!S_ISREG(inode->i_mode)){
  /* No ->release on the other fops: the handle would leak until eviction. */
  dtfs_queue_close(inode,fh);
  return finish_no_open(file,alias);
 }
 file->private_data=df;
 df->fh=fh;
 ret=finish_open(file,dentry,NULL);
 if(!ret){
  dtfs_rdp_schedule(dentry->d_parent);
  return 0;
 }
 file->private_data=NULL;
 /* dtfs_open() already ran through the NULL-open finish_open above and
  * took its open_refs reference; this completion failed before
  * FMODE_OPENED stuck, so release will never run to balance it. */
 if (df->counted_open) {
  dtfs_open_files_release(sbi);
  df->counted_open = false;
 }
 atomic_dec(&DTFS_I(inode)->open_refs);
close_fh:
 dtfs_rpc(dir->i_sb,DTFS_CLOSE,be64_to_cpu(stat->ino),fh,0,0,0,NULL,0,NULL,0,NULL);
free_df:
 kfree(df);dtfs_unreserve(sbi,sizeof(*df));
 return ret;
}
static int dtfs_atomic_open(struct inode *dir,struct dentry *dentry,struct file *file,
 unsigned int flags,umode_t mode)
{
 struct dentry *alias=NULL;
 struct inode *inode;

 struct dtfs_file *df=NULL;
 u8 response[sizeof(struct dtfs_stat)+sizeof(__be64)+sizeof(__be32)];
 struct dtfs_stat *stat=(struct dtfs_stat *)response;
 size_t len;
 u64 fh,owner=((u64)from_kuid(&init_user_ns,current_fsuid())<<32)|from_kgid(&init_user_ns,current_fsgid());
 u32 created;
 int ret;
 /* Local-first metadata: serve the lookup (and the create leg) locally and
  * let the VFS call ->open itself -- the fuse/9p atomic_open pattern.  A
  * bare -EOPNOTSUPP is NOT a fallback in modern kernels: lookup_open()
  * returns the error to the caller verbatim. */
 if (dtfs_journal_ok(DTFS_SB(dir->i_sb))) {
  struct dentry *lres = NULL;

  if (d_in_lookup(dentry)) {
   lres = dtfs_lookup(dir, dentry, 0);
   if (IS_ERR(lres))
    return PTR_ERR(lres);
   if (lres)
    dentry = lres;
  }
  if (!(flags & O_CREAT) || d_really_is_positive(dentry))
   return finish_no_open(file, lres);
  file->f_mode |= FMODE_CREATED;
  ret = dtfs_create_common(dir, dentry, mode, DTFS_CREATE, 0);
  if (ret) {
   dput(lres);
   return ret;
  }
  /* B01 ACL: the local-journal create path never went through
   * dtfs_create(), so the parent's default ACL was dropped here -- the
   * gate's open(O_CREAT) child had no inherited entries while ext4 did.
   * posix_acl_create() reads ACL_TYPE_DEFAULT through ->get_acl (local or
   * server xattr) and yields the ACL-masked mode plus the child ACLs. */
  dtfs_inherit_default_acl(&nop_mnt_idmap, dir, dentry);
  return finish_no_open(file, lres);
 }
 if(d_in_lookup(dentry) && !(flags&O_CREAT) && !(flags&O_DIRECTORY) &&
    (DTFS_SB(dir->i_sb)->caps_granted & DTFS_CAP_LOOKUP_OPEN))
  return dtfs_lookup_open(dir,dentry,file,flags);
 if(d_in_lookup(dentry)){
  alias=dtfs_lookup(dir,dentry,0);
  if(IS_ERR(alias))return PTR_ERR(alias);
  if(alias)dentry=alias;
 }
 if(!(flags&O_CREAT)||d_really_is_positive(dentry))return finish_no_open(file,alias);
 if(sb_rdonly(dir->i_sb)){ret=-EROFS;goto out;}
 ret = dtfs_acl_check_dentry(DTFS_SB(dir->i_sb), dentry,
                             DTFS_ACL_PERM_READ | DTFS_ACL_PERM_WRITE);
 if (ret)
  goto out;
 ret = dtfs_quota_check_inodes(DTFS_SB(dir->i_sb), 1);
 if (ret)
  goto out;
 mode|=S_IFREG;ret=dtfs_create_mode(dir,&mode);if(ret)goto out;
 ret=dtfs_charge_admit(DTFS_SB(dir->i_sb),sizeof(*df),false);if(ret)goto out;
 df=kzalloc(sizeof(*df),GFP_NOFS|__GFP_NORETRY);
 if(!df){dtfs_unreserve(DTFS_SB(dir->i_sb),sizeof(*df));ret=-ENOMEM;goto out;}
 ret=dtfs_rpc(dir->i_sb,DTFS_CREATE_OPEN,dir->i_ino,0,owner,mode,
              dtfs_server_open_flags(flags),
              dentry->d_name.name,dentry->d_name.len,response,sizeof(response),&len);
 if(ret)goto free_df;
 if(len!=sizeof(response)){ret=-EPROTO;goto free_df;}
 fh=get_unaligned_be64(response+sizeof(*stat));
 created=get_unaligned_be32(response+sizeof(*stat)+sizeof(__be64));
 if(!fh||created>1||be32_to_cpu(stat->kind)!=1||((flags&O_EXCL)&&!created)){
  ret=-EPROTO;goto close_fh;
 }
 {
  bool has_local_pending = false;

  if (!created) {
   ret = dtfs_reconcile_post_lookup_stat(dir->i_sb, stat, true,
                                         &has_local_pending);
   if (ret)
    goto close_fh;
  }
  inode = dtfs_iget_pending(dir->i_sb, stat, has_local_pending);
 }
 if(IS_ERR(inode)){ret=PTR_ERR(inode);goto close_fh;}
 dentry->d_time=jiffies;d_instantiate(dentry,inode);
 if(created){
  file->f_mode|=FMODE_CREATED;
  /* B01 sparse-hole: the inode was just created empty; the (empty) local
   * written-extent map is its complete data description. */
  DTFS_I(inode)->ext_authoritative = true;
  if (S_ISREG(inode->i_mode))
   atomic_set(&DTFS_I(inode)->fresh_write_pending, 1);
  /* B01 ACL: CREATE_OPEN can return FMODE_CREATED, so it is a create entry
   * path and must inherit the parent's default ACL like dtfs_create(). */
  dtfs_inherit_default_acl(&nop_mnt_idmap, dir, dentry);
 }
 ret = dtfs_open_files_acquire(DTFS_SB(dir->i_sb));
 if (ret)
  goto close_fh;
 df->counted_open = true;
 ret=finish_open(file,dentry,generic_file_open);
 if(ret) {
  dtfs_open_files_release(DTFS_SB(dir->i_sb));
  df->counted_open = false;
  goto close_fh;
 }
 df->fh=fh;file->private_data=df;
 dtfs_clean_lru_del(inode);
 /* This completion path calls generic_file_open, not dtfs_open: pair the
  * release-side decrement here. */
 atomic_inc(&DTFS_I(inode)->open_refs);
 if (created)
  atomic64_inc(&DTFS_SB(dir->i_sb)->quota_used_inodes);
 if (S_ISREG(inode->i_mode) && (file->f_mode & FMODE_WRITE)) {
  dtfs_register_live_fh(inode, df);
  atomic_inc(&DTFS_I(inode)->open_writers);
 }
 /* K-P1-3: opening an existing file via CREATE_OPEN skips dtfs_open(), so
  * honor close-to-open coherence here as well. */
 if (!created)
  dtfs_open_coherence_check(inode, file);
 if (dtfs_local_dir_fastpath(DTFS_SB(dir->i_sb)))
  dtfs_touch_dir_local(dir, false, false);
 else
  dtfs_refresh(dir);
 dput(alias);return 0;
close_fh:
 if(fh)dtfs_rpc(dir->i_sb,DTFS_CLOSE,be64_to_cpu(stat->ino),fh,0,0,0,NULL,0,NULL,0,NULL);
free_df:
 kfree(df);dtfs_unreserve(DTFS_SB(dir->i_sb),sizeof(*df));
out:
 dput(alias);return ret;
}
static int dtfs_create(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
 umode_t mode, bool excl)
{
 int ret = dtfs_create_common(dir, dentry, mode, DTFS_CREATE, 0);

 if (!ret)
  dtfs_inherit_default_acl(idmap, dir, dentry);
 return ret;
}
static int dtfs_mkdir(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, umode_t mode)
{
 int ret = dtfs_create_common(dir, dentry, mode, DTFS_MKDIR, 0);

 if (!ret)
  dtfs_inherit_default_acl(idmap, dir, dentry);
 return ret;
}
static int dtfs_tmpfile(struct mnt_idmap *idmap, struct inode *dir, struct file *file, umode_t mode)
{
 u8 reply[sizeof(struct dtfs_stat)+sizeof(__be64)];
 struct dtfs_stat *stat=(struct dtfs_stat *)reply;
 struct inode *inode;
 size_t len;
 u64 pin,owner=((u64)from_kuid(&init_user_ns,current_fsuid())<<32)|from_kgid(&init_user_ns,current_fsgid());
 int ret;
 if(sb_rdonly(dir->i_sb))return -EROFS;
 ret = dtfs_quota_check_inodes(DTFS_SB(dir->i_sb), 1);
 if (ret)
  return ret;
 mode|=S_IFREG;ret=dtfs_create_mode(dir,&mode);if(ret)return ret;
 /* LOCAL_META ordering gate: a just-created overlay workdir is journal-local
  * and unknown to the server yet; the TMPFILE RPC must wait for its CREATE
  * record (without this, overlay prints "upper fs does not support tmpfile"
  * on op=29 ENOENT).  No-op for server-created directories. */
 ret=dtfs_meta_gate(dir);if(ret)return ret;
 ret=dtfs_rpc(dir->i_sb,DTFS_TMPFILE,dir->i_ino,0,owner,0,mode,NULL,0,reply,sizeof(reply),&len);
 if(ret)return ret;
 if(len!=sizeof(reply))return -EPROTO;
 pin=get_unaligned_be64(reply+sizeof(*stat));
 if(!pin || be32_to_cpu(stat->kind)!=1 || be32_to_cpu(stat->nlink)!=0)return -EPROTO;
 inode=dtfs_iget(dir->i_sb,stat);
 if(IS_ERR(inode)){
  dtfs_rpc(dir->i_sb,DTFS_CLOSE,be64_to_cpu(stat->ino),pin,0,0,0,NULL,0,NULL,0,NULL);
  return PTR_ERR(inode);
 }
 DTFS_I(inode)->tmp_fh=pin;
 /* d_tmpfile drops one initial link; remote stage is already zero-linked. */
 set_nlink(inode,1);d_tmpfile(file,inode);
 /* B01 sparse-hole: an O_TMPFILE file starts empty -- the map is
  * authoritative.  B01 ACL: tmpfile() is a create entry path and must
  * inherit the parent's default ACL (ext4 does). */
 DTFS_I(inode)->ext_authoritative = true;
 atomic_set(&DTFS_I(inode)->fresh_write_pending, 1);
 dtfs_inherit_default_acl(idmap, dir, file->f_path.dentry);
 /* Complete the open inside ->tmpfile like ext4/shmem: vfs_tmpfile() runs
  * may_open() on file->f_path after this returns and dputs its own child
  * reference, so without finish_open() the dentry would already be dead
  * (d_inode NULL) and every O_TMPFILE open failed with ENOENT.  Spelled out
  * instead of finish_open_simple(): the pinned 5.15 headers lack it. */
 return finish_open(file, file->f_path.dentry, NULL);
}
static int dtfs_mknod(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry,
 umode_t mode, dev_t dev)
{
 int ret = dtfs_create_common(dir, dentry, mode, DTFS_MKNOD, dev);

 if (!ret)
  dtfs_inherit_default_acl(idmap, dir, dentry);
 return ret;
}
static int dtfs_remove(struct inode *dir, struct dentry *dentry, unsigned int op)
{
 struct dtfs_sb *sbi = DTFS_SB(dir->i_sb);
 struct inode *victim = d_inode(dentry);
 bool do_discard = false;
 u64 victim_ino = 0;
 int ret;
 if (sb_rdonly(dir->i_sb))
  return -EROFS;
 ret = dtfs_acl_check_dentry(sbi, dentry, DTFS_ACL_PERM_DELETE);
 if (ret)
  return ret;
 if (op == DTFS_UNLINK && victim && S_ISREG(victim->i_mode) &&
     victim->i_nlink <= 1 && sbi->has_data_channel &&
     dtfs_inode_has_local_writes(victim)) {
  do_discard = true;
  victim_ino = victim->i_ino;
 }
 if (dtfs_journal_ok(sbi))
  ret = dtfs_local_unlink(dir, dentry, op == DTFS_RMDIR);
 else
  ret = dtfs_rpc(dir->i_sb, op, dir->i_ino, 0, 0, 0, 0,
                 dentry->d_name.name, dentry->d_name.len, NULL, 0, NULL);
 if (!ret) {
  if (op == DTFS_RMDIR)
   clear_nlink(victim);
  else
   drop_nlink(victim);
  /* Best-effort discard of un-uploaded temp-file bytes in dtfs-clientd;
   * preserve POSIX unlink-while-open by skipping when open_refs > 0
   * (dtfs_evict_inode sends the discard once the last fd closes). */
  if (do_discard && !atomic_read(&DTFS_I(victim)->open_refs)) {
   WRITE_ONCE(DTFS_I(victim)->data_discarded, true);
   dtfs_queue_discard(sbi, victim_ino);
  }
  if (dtfs_local_dir_fastpath(sbi))
   dtfs_touch_dir_local(dir, false, op == DTFS_RMDIR);
  else
   dtfs_refresh(dir);
 }
 return ret;
}
static int dtfs_unlink(struct inode *dir, struct dentry *dentry) { return dtfs_remove(dir,dentry,DTFS_UNLINK); }
static int dtfs_rmdir(struct inode *dir, struct dentry *dentry) { return dtfs_remove(dir,dentry,DTFS_RMDIR); }
static int dtfs_link(struct dentry *source, struct inode *dir, struct dentry *target)
{
 struct dtfs_stat stat;
 struct inode *inode = d_inode(source);
 size_t len;
 int ret;
 if (sb_rdonly(dir->i_sb))
  return -EROFS;
 if (!inode)
  return -ENOENT;
 ret = dtfs_acl_check_dentry(DTFS_SB(dir->i_sb), target, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 if (dtfs_journal_ok(DTFS_SB(dir->i_sb))) {
  struct dtfs_sb *lsbi = DTFS_SB(dir->i_sb);
  struct dtfs_inode *ldi = DTFS_I(dir);
  struct dtfs_dir_ent *lent;
  struct dtfs_stat lstat;
  struct timespec64 lnow;
  u8 lbody[20 + NAME_MAX];
  u32 llen = target->d_name.len;
  u64 lseq;
  int lret;

  lret = dtfs_dir_ensure_snapshot(dir);
  if (lret)
   return lret;
  mutex_lock(&ldi->dir_snap_lock);
  lent = dtfs_dir_find_locked(ldi, target->d_name.name, llen);
  mutex_unlock(&ldi->dir_snap_lock);
  if (lent)
   return -EEXIST;
  put_unaligned_be64(dir->i_ino, lbody);
  put_unaligned_be64(inode->i_ino, lbody + 8);
  put_unaligned_be32(llen, lbody + 16);
  memcpy(lbody + 20, target->d_name.name, llen);
  lret = dtfs_journal_append(lsbi, DTFS_J_LINK, lbody, 20 + llen, &lseq);
  if (lret)
   return lret;
  if (lseq > READ_ONCE(DTFS_I(inode)->create_seq))
   WRITE_ONCE(DTFS_I(inode)->create_seq, lseq);
  inc_nlink(inode);
  inode_set_ctime_to_ts(inode, current_time(inode));
  ktime_get_real_ts64(&lnow);
  memset(&lstat, 0, sizeof(lstat));
  lstat.ino = cpu_to_be64(inode->i_ino);
  lstat.size = cpu_to_be64(i_size_read(inode));
  lstat.atime_ns = cpu_to_be64(inode_get_atime_sec(inode) * NSEC_PER_SEC +
                               inode_get_atime_nsec(inode));
  lstat.mtime_ns = cpu_to_be64(inode_get_mtime_sec(inode) * NSEC_PER_SEC +
                               inode_get_mtime_nsec(inode));
  lstat.ctime_ns = cpu_to_be64(timespec64_to_ns(&lnow));
  lstat.mode = cpu_to_be32(inode->i_mode);
  lstat.uid = cpu_to_be32(from_kuid(&init_user_ns, inode->i_uid));
  lstat.gid = cpu_to_be32(from_kgid(&init_user_ns, inode->i_gid));
  lstat.nlink = cpu_to_be32(inode->i_nlink);
  lstat.kind = cpu_to_be32(dtfs_local_kind(inode->i_mode));
  mutex_lock(&ldi->dir_snap_lock);
  lent = dtfs_dir_add_locked(lsbi, ldi, target->d_name.name, llen,
                             inode->i_ino, &lstat);
  if (lent)
   lent->create_seq = DTFS_I(inode)->create_seq;
  else
   WRITE_ONCE(ldi->dir_snapped, false);
  mutex_unlock(&ldi->dir_snap_lock);
  ihold(inode);
  target->d_time = jiffies;
  d_instantiate(target, inode);
  if (dtfs_local_dir_fastpath(lsbi))
   dtfs_touch_dir_local(dir, false, false);
  else
   dtfs_refresh(dir);
  return 0;
 }
 ret = dtfs_rpc(dir->i_sb, DTFS_LINK, inode->i_ino, dir->i_ino, 0, 0, 0,
                target->d_name.name, target->d_name.len, &stat, sizeof(stat), &len);
 if (ret)
  return ret;
 if (len != sizeof(stat))
  return -EPROTO;
 dtfs_apply_stat(inode, &stat);
 ihold(inode);
 target->d_time=jiffies;
 d_instantiate(target, inode);
 if (dtfs_local_dir_fastpath(DTFS_SB(dir->i_sb)))
  dtfs_touch_dir_local(dir, false, false);
 else
  dtfs_refresh(dir);
 return 0;
}
static int dtfs_rename(struct mnt_idmap *idmap, struct inode *old_dir, struct dentry *old,
 struct inode *new_dir, struct dentry *new, unsigned int flags)
{
 struct dtfs_sb *sbi = DTFS_SB(old_dir->i_sb);
 struct inode *target = d_inode(new);
 bool discard_target = false;
 u64 discard_target_ino = 0;
 u8 payload[4 + NAME_MAX * 2];
 int ret;
 if (sb_rdonly(old_dir->i_sb))
  return -EROFS;
 ret = dtfs_acl_check_dentry(sbi, old, DTFS_ACL_PERM_DELETE);
 if (ret)
  return ret;
 ret = dtfs_acl_check_dentry(sbi, new, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 if (flags & ~(RENAME_NOREPLACE | RENAME_EXCHANGE | RENAME_WHITEOUT))
  return -EINVAL;
 if ((flags & RENAME_EXCHANGE) && (flags & RENAME_WHITEOUT))
  return -EINVAL;
 put_unaligned_be32(old->d_name.len, payload);
 memcpy(payload + 4, old->d_name.name, old->d_name.len);
 memcpy(payload + 4 + old->d_name.len, new->d_name.name, new->d_name.len);
 /* Replacing a name unlinks the target inode server-side; only pin it when
  * another open fd or extra VFS reference (e.g. overlayfs) keeps it reachable
  * beyond this target dentry (K-P1-5). */
 if (!(flags & RENAME_EXCHANGE) && target && target != d_inode(old) &&
     target->i_nlink <= 1) {
  if (atomic_read(&DTFS_I(target)->open_refs) > 0 ||
      atomic_read(&target->i_count) > 1)
   dtfs_pin_inode(target);
  if (S_ISREG(target->i_mode) && sbi->has_data_channel &&
      dtfs_inode_has_local_writes(target)) {
   discard_target = true;
   discard_target_ino = target->i_ino;
  }
 }
 if (dtfs_journal_ok(sbi))
  ret = dtfs_local_rename(old_dir, old, new_dir, new, flags);
 else
  ret = dtfs_rpc(old_dir->i_sb, DTFS_RENAME, old_dir->i_ino, new_dir->i_ino, 0, 0, flags,
                 payload, 4 + old->d_name.len + new->d_name.len, NULL, 0, NULL);
 if (!ret) {
  /* Phase 4: rename is an invalidation point (the frozen design); drop the
   * disk entries of the moved inode and of a replaced target before the
   * in-core link counts change. */
  dtfs_disk_invalidate_ino(d_inode(old)->i_ino);
  if (target && target != d_inode(old))
   dtfs_disk_invalidate_ino(target->i_ino);
  /* The replaced target lost its last link: rename(2) does not update link
   * counts for the filesystem.  Keep the in-core count in step with the
   * server so release/eviction and the writeback ENOENT rule see nlink 0. */
  if (target && target != d_inode(old) && !(flags & RENAME_EXCHANGE)) {
   if (S_ISDIR(target->i_mode))
    clear_nlink(target);
   else
    drop_nlink(target);
   /* P2-13: enqueue async BARRIER_DISCARD for a replaced regular target
    * that has no remaining open fds; open targets discard on evict_inode. */
   if (discard_target && !atomic_read(&DTFS_I(target)->open_refs) &&
       !READ_ONCE(DTFS_I(target)->data_discarded)) {
    WRITE_ONCE(DTFS_I(target)->data_discarded, true);
    dtfs_queue_discard(sbi, discard_target_ino);
   }
  }
  if (dtfs_local_dir_fastpath(sbi)) {
   dtfs_touch_dir_local(old_dir, false, false);
   dtfs_touch_dir_local(new_dir, false, false);
   dtfs_touch_inode_local(d_inode(old));
   if (target)
    dtfs_touch_inode_local(target);
  } else {
   dtfs_refresh(old_dir);
   dtfs_refresh(new_dir);
   dtfs_refresh(d_inode(old));
   if (target)
    dtfs_refresh(target);
  }
 }
 return ret;
}
static int dtfs_symlink(struct mnt_idmap *idmap, struct inode *dir, struct dentry *dentry, const char *target)
{
 struct dtfs_slot *slot;
 struct dtfs_stat stat;
 struct inode *inode;
 size_t target_len = strlen(target), len = 0;
 int ret;
 if (sb_rdonly(dir->i_sb))
  return -EROFS;
 ret = dtfs_acl_check_dentry(DTFS_SB(dir->i_sb), dentry, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 ret = dtfs_quota_check_inodes(DTFS_SB(dir->i_sb), 1);
 if (ret)
  return ret;
 if (target_len >= PATH_MAX)
  return -ENAMETOOLONG;
 if (dtfs_journal_ok(DTFS_SB(dir->i_sb)))
  return dtfs_local_new(dir, dentry, S_IFLNK | 0777, 3, 0, target,
                        (u32)target_len);
 slot = dtfs_begin(dir->i_sb);
 if (IS_ERR(slot))
  return PTR_ERR(slot);
 put_unaligned_be32(dentry->d_name.len, slot->buffer);
 memcpy(slot->buffer + 4, dentry->d_name.name, dentry->d_name.len);
 memcpy(slot->buffer + 4 + dentry->d_name.len, target, target_len);
 ret = dtfs_exchange(DTFS_SB(dir->i_sb), slot, DTFS_SYMLINK, dir->i_ino, 0,
     ((u64)from_kuid(&init_user_ns,current_fsuid()) << 32) | from_kgid(&init_user_ns,current_fsgid()),
     0, 0777, 4 + dentry->d_name.len + target_len, &len);
 if (!ret && len != sizeof(stat))
  ret = -EPROTO;
 if (!ret)
  memcpy(&stat, slot->buffer, sizeof(stat));
 dtfs_slot_put(DTFS_SB(dir->i_sb), slot);
 if (ret)
  return ret;
 inode = dtfs_iget(dir->i_sb, &stat);
 if (IS_ERR(inode))
  return PTR_ERR(inode);
 dentry->d_time=jiffies;
 d_instantiate(dentry, inode);
 return 0;
}
struct dtfs_link_buffer { struct dtfs_budget *budget; char target[]; };
static void dtfs_free_link(void *pointer)
{
 struct dtfs_link_buffer *buf=pointer;
 struct dtfs_budget *budget=buf->budget;
 atomic64_sub(roundup_pow_of_two(sizeof(*buf)+PATH_MAX+1),&budget->used);
 dtfs_pool_release(roundup_pow_of_two(sizeof(*buf)+PATH_MAX+1));
 kfree(buf);dtfs_budget_put(budget);
}
static const char *dtfs_get_link(struct dentry *dentry, struct inode *inode, struct delayed_call *done)
{
 char *target;
 struct dtfs_link_buffer *buf;
 size_t len;
 int ret;
 if (!dentry)
  return ERR_PTR(-ECHILD);
 if (DTFS_I(inode)->local_target) {
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

  ret=dtfs_charge_admit(sbi,roundup_pow_of_two(sizeof(*buf)+PATH_MAX+1),false);
  if(ret)return ERR_PTR(ret);
  buf=kmalloc(sizeof(*buf)+PATH_MAX+1,GFP_NOFS | __GFP_NORETRY);
  if(!buf){dtfs_unreserve(sbi,roundup_pow_of_two(sizeof(*buf)+PATH_MAX+1));return ERR_PTR(-ENOMEM);}
  buf->budget=sbi->budget; refcount_inc(&buf->budget->refs);target=buf->target;
  memcpy(target, DTFS_I(inode)->local_target,
         DTFS_I(inode)->local_target_len + 1);
  set_delayed_call(done, dtfs_free_link, buf);
  return target;
 }
 /* A locally created symlink reloaded from the server needs its CREATE
  * record applied before READLINK can succeed. */
 ret = dtfs_meta_gate(inode);
 if (ret)
  return ERR_PTR(ret);
 ret=dtfs_charge_admit(DTFS_SB(inode->i_sb),roundup_pow_of_two(sizeof(*buf)+PATH_MAX+1),false);
 if(ret)return ERR_PTR(ret);
 buf=kmalloc(sizeof(*buf)+PATH_MAX+1,GFP_NOFS | __GFP_NORETRY);
 if(!buf){dtfs_unreserve(DTFS_SB(inode->i_sb),roundup_pow_of_two(sizeof(*buf)+PATH_MAX+1));return ERR_PTR(-ENOMEM);}
 buf->budget=DTFS_SB(inode->i_sb)->budget; refcount_inc(&buf->budget->refs);target=buf->target;
 ret = dtfs_rpc(inode->i_sb, DTFS_READLINK, inode->i_ino, 0, 0, 0, 0,
                NULL, 0, target, PATH_MAX, &len);
 if (ret) {
  dtfs_free_link(buf);
  return ERR_PTR(ret);
 }
 if (memchr(target, '\0', len)) {
  dtfs_free_link(buf);
  return ERR_PTR(-EPROTO);
 }
 target[len] = 0;
 set_delayed_call(done, dtfs_free_link, buf);
 return target;
}
static void dtfs_register_live_fh(struct inode *inode, struct dtfs_file *df)
{
 struct dtfs_inode *di = DTFS_I(inode);
 if (!df || !df->fh)
  return;
 mutex_lock(&di->wb_lock);
 if (!di->live_fh)
  di->live_fh = df->fh;
 mutex_unlock(&di->wb_lock);
}
/* A03 append-duplication (2026-11-21): the kernel client resolves O_APPEND
 * locally -- the VFS puts ki_pos at i_size under inode_lock and every dirty
 * page is drained as a WRITE frame carrying its explicit page offset.  A
 * server handle opened with O_APPEND therefore must never receive those
 * frames: the Rust server appends any write on an O_APPEND handle at its
 * current EOF (core/fs.rs write_target), so a re-sent frontier page --
 * partially persisted, re-dirtied by later appends, drained again as a full
 * page -- is APPENDED instead of overwritten, duplicating the overlap at
 * EOF (A03 tier-cold: +6/+7 records of 512 B).  The client borrows the
 * application's live handle for writeback (dtfs_wb_ensure live_fh), which
 * is exactly how the append flag reached the server.  Strip O_APPEND from
 * the flags sent with OPEN/CREATE_OPEN: append semantics stay purely
 * client-side, which is where the offset decision is made.
 */
static u32 dtfs_server_open_flags(unsigned int flags)
{
 return flags & ~(u32)O_APPEND;
}
/* v0.3 P0-2: close-to-open validation on shared mounts.  Zero RPCs in
 * SingleWriter mode.  Runs outside invalidate_lock before the open fd is
 * returned to userspace. */
static void dtfs_open_coherence_check(struct inode *inode, struct file *file)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);
 u64 cseq;
 bool content_changed = false;

 if (!S_ISREG(inode->i_mode) || dtfs_is_single_writer(sbi))
  return;
 if (file->f_mode & FMODE_CREATED)
  return;
 cseq = READ_ONCE(di->create_seq);
 if (di->ino_local && cseq &&
     atomic64_read(&sbi->journal_applied) < (s64)cseq)
  return;
 if (!dtfs_refresh_gen(inode, &content_changed) && content_changed)
  dtfs_invalidate_remote_content(inode, false);
}
static int dtfs_open(struct inode *inode, struct file *file)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_file *df;
 __be64 fh;
 size_t len;
 int ret;
 if(sb_rdonly(inode->i_sb) && (file->f_mode & FMODE_WRITE))return -EROFS;
 ret = dtfs_acl_check_dentry(sbi, file->f_path.dentry,
                             (file->f_mode & FMODE_WRITE) ?
                             (DTFS_ACL_PERM_READ | DTFS_ACL_PERM_WRITE) :
                             DTFS_ACL_PERM_READ);
 if (ret)
  return ret;
 /* LOOKUP_OPEN(36) returned the stat and a server handle in one round trip;
  * dtfs_atomic_open installed that handle before finish_open() called back
  * into this ->open, so a second OPEN RPC must not be issued. */
 df = file->private_data;
 if (df && df->fh) {
  if (!df->counted_open) {
   ret = dtfs_open_files_acquire(sbi);
   if (ret)
    return ret;
   df->counted_open = true;
  }
  dtfs_clean_lru_del(inode);
  if (READ_ONCE(DTFS_I(inode)->pin_fh))
   atomic64_inc(&sbi->ev_open_pinned);
  /* Paired with dtfs_release: this path skips the install label below. */
  atomic_inc(&DTFS_I(inode)->open_refs);
  if (S_ISREG(inode->i_mode) && (file->f_mode & FMODE_WRITE)) {
   dtfs_register_live_fh(inode, df);
   atomic_inc(&DTFS_I(inode)->open_writers);
  }
  dtfs_open_coherence_check(inode, file);
  return 0;
 }
 ret = dtfs_open_files_acquire(sbi);
 if (ret)
  return ret;
 ret=dtfs_charge_admit(sbi,sizeof(*df),false);
 if(ret) {
  dtfs_open_files_release(sbi);
  return ret;
 }
 df = kzalloc(sizeof(*df), GFP_NOFS | __GFP_NORETRY);
 if (!df) {
  dtfs_unreserve(sbi,sizeof(*df));
  dtfs_open_files_release(sbi);
  return -ENOMEM;
 }
 df->counted_open = true;
 mutex_lock(&DTFS_I(inode)->wb_lock);
 if(DTFS_I(inode)->tmp_fh){
  df->fh=DTFS_I(inode)->tmp_fh;DTFS_I(inode)->tmp_fh=0;
  mutex_unlock(&DTFS_I(inode)->wb_lock);
  goto install;
 }
 mutex_unlock(&DTFS_I(inode)->wb_lock);
 if (dtfs_journal_ok(DTFS_SB(inode->i_sb))) {
  /* Local-first: no server handle at open time.  Cold reads fall back to
   * the by-ino handle retry; writeback opens lazily in wb_ensure. */
  df->fh = 0;
  goto install;
 }
 /* Speed mode 只读句柄池：独占+memory 下首个只读 open 建一次服务端句柄，
  * 其余只读 open 全复用（dpkg/overlay 的 read-open 风暴零 RPC）。 */
 if (!(file->f_mode & FMODE_WRITE) &&
     dtfs_local_dir_fastpath(DTFS_SB(inode->i_sb)) &&
     DTFS_SB(inode->i_sb)->fsync_memory) {
  struct dtfs_inode *di = DTFS_I(inode);

  mutex_lock(&di->wb_lock);
  if (di->read_fh) {
   df->fh = di->read_fh;
   df->borrowed = true;
   di->read_fh_refs++;
   mutex_unlock(&di->wb_lock);
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_pooled);
   goto install;
  }
  mutex_unlock(&di->wb_lock);
  ret = dtfs_rpc(inode->i_sb, DTFS_OPEN, inode->i_ino, 0, 0, 0, O_RDONLY,
                 NULL, 0, &fh, sizeof(fh), &len);
  if (ret || len != sizeof(fh) || !be64_to_cpu(fh)) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_err);
   if (ret == -EMFILE)
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_emfile);
   pr_warn_ratelimited("dtfs: OPEN(pool) ino=%lu err=%d len=%zu\n",
                       inode->i_ino, ret, len);
   if (df->counted_open)
    dtfs_open_files_release(sbi);
   kfree(df);
   dtfs_unreserve(DTFS_SB(inode->i_sb), sizeof(*df));
   return ret ? ret : -EPROTO;
  }
  {
   u64 mine = be64_to_cpu(fh), use;

   mutex_lock(&di->wb_lock);
   if (!di->read_fh) {
    di->read_fh = mine;
    di->read_fh_refs = 0;
   }
   use = di->read_fh;
   di->read_fh_refs++;
   mutex_unlock(&di->wb_lock);
   if (use != mine)
    dtfs_queue_close(inode, mine);
   df->fh = use;
   df->borrowed = true;
  }
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_pooled);
  goto install;
 }
 ret = dtfs_rpc(inode->i_sb, DTFS_OPEN, inode->i_ino, 0, 0, 0,
                dtfs_server_open_flags(file->f_flags),
                NULL, 0, &fh, sizeof(fh), &len);
 if (!ret && (len != sizeof(fh) || !be64_to_cpu(fh)))
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_err);
 if (ret || len != sizeof(fh) || !be64_to_cpu(fh)) {
  struct dtfs_inode *di = DTFS_I(inode);
  if (ret == -EMFILE)
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_emfile);
  if (ret == -ENOENT) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_enoent);
   pr_warn_ratelimited("dtfs: OPEN(ino=%lu flags=0x%x) -> ENOENT nlink=%u pin=%llu tmp=%llu live=%llu wb=%llu icount=%d\n",
    inode->i_ino, file->f_flags, inode->i_nlink,
    (unsigned long long)READ_ONCE(di->pin_fh),
    (unsigned long long)READ_ONCE(di->tmp_fh),
    (unsigned long long)READ_ONCE(di->live_fh),
    (unsigned long long)READ_ONCE(di->wb_fh),
    atomic_read(&inode->i_count));
  }
  if (df->counted_open)
   dtfs_open_files_release(sbi);
  kfree(df);
  dtfs_unreserve(DTFS_SB(inode->i_sb),sizeof(*df));
  return ret ? ret : -EPROTO;
 }
 df->fh = be64_to_cpu(fh);
install:
 dtfs_clean_lru_del(inode);
 if (READ_ONCE(DTFS_I(inode)->pin_fh))
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_pinned);
 atomic_inc(&DTFS_I(inode)->open_refs);
 file->private_data = df;
 if (S_ISREG(inode->i_mode) && (file->f_mode & FMODE_WRITE)) {
  dtfs_register_live_fh(inode, df);
  atomic_inc(&DTFS_I(inode)->open_writers);
 }
 dtfs_open_coherence_check(inode, file);
 return 0;
}
static int dtfs_release(struct inode *inode, struct file *file)
{
 struct dtfs_file *df = file->private_data;
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 if (!df)
  return 0;
 atomic_dec(&di->open_refs);
 if ((file->f_mode & FMODE_WRITE) && S_ISREG(inode->i_mode))
  atomic_dec_if_positive(&di->open_writers);
 if ((file->f_mode & FMODE_WRITE) && !dtfs_cache_first(sbi)) {
  /* G11 W2: staged bytes are acknowledged-but-unsent writes of this file;
   * the close-time drain keeps their server receipt promise unchanged.  It
   * is bounded by drain_sync_fail_ms: close never promises durability, and
   * a dead link must not pin the exiting process (D3 both-frozen contract). */
  int wb_ret;

  if (!dtfs_is_single_writer(sbi))
   dtfs_mtime_flush(inode, false);
  wb_ret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX,
        clamp_t(unsigned int, READ_ONCE(dtfs_drain_sync_fail_ms),
                100U, 60000U));

  if (!wb_ret)
   wb_ret = dtfs_writeback_sync(inode, 0, LLONG_MAX);
  /* v0.3 P0-2 close-to-open visibility: ONLY in shared mode
   * (!dtfs_is_single_writer) with split data channel, flush dtfs-clientd's
   * pack buffer to BOS + CommitDataBatch so S3/FUSE immediately observe
   * writes on close.  SingleWriter (exclusive=1 && !coherence_shared) MUST
   * NEVER pay DTFS_BARRIER_FLUSH on release! */
  if (!wb_ret && S_ISREG(inode->i_mode) && !dtfs_is_single_writer(sbi)) {
   /* P2-11: flush both create_seq and attr_seq (e.g. mtime/chmod/truncate)
    * before completing the shared-mode release barrier. */
   if (sbi->journal_initialized) {
    u64 wait_seq = max(READ_ONCE(di->create_seq), READ_ONCE(di->attr_seq));

    if (wait_seq && (s64)wait_seq > atomic64_read(&sbi->journal_applied))
     (void)dtfs_meta_gate_seq_until(sbi, wait_seq,
                                    jiffies + msecs_to_jiffies(30000));
   }
   if (sbi->has_data_channel &&
       (READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER)) {
    wb_ret = dtfs_data_barrier(sbi, inode->i_ino, DTFS_BARRIER_FLUSH, 0);
    if (!wb_ret)
     atomic64_inc(&sbi->ev_coherence_release_flush);
   }
  }
  /* close(2) never reports writeback errors: Linux documents close error
   * reporting as unreliable, and dpkg aborts a build when close on an
   * existing file fails (the observed "status - close: No such file or
   * directory").  The error stays recorded in the mapping and surfaces at
   * the next fsync/write/fault, which are the barriers that matter. */
  if (wb_ret)
   atomic64_inc(&sbi->ev_close_wb_err);
 }
 if (df->borrowed) {
  /* 池化只读句柄由 inode 持有、evict 时统一关闭；这里只归还借用计数。 */
  mutex_lock(&di->wb_lock);
  if (di->read_fh == df->fh && di->read_fh_refs)
   di->read_fh_refs--;
  mutex_unlock(&di->wb_lock);
  if (df->counted_open)
   dtfs_open_files_release(sbi);
  if (!atomic_read(&di->open_refs))
   dtfs_clean_lru_touch(inode);
  kfree(df);
  dtfs_unreserve(DTFS_SB(inode->i_sb), sizeof(*df));
  file->private_data = NULL;
  return 0;
 }
 if (df->fh) {
  bool parked = false;
  mutex_lock(&di->wb_lock);
  if (di->live_fh == df->fh)
   di->live_fh = 0;
  /* An unlinked inode must stay openable by inode until the client drops
  * its last reference (overlayfs reopens the real file after a copy-up):
  * keep this handle as the pin instead of closing it.  The inode is
  * evicted as soon as its last reference goes away (always-drop super),
  * and eviction closes the pin, so the server holds the inode exactly as
  * long as the client can still reach it. */
  if (inode->i_nlink == 0 && !di->pin_fh) {
   di->pin_fh = df->fh;
   parked = true;
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_pin_parked);
   pr_debug("dtfs: pin ino=%lu parked from close fh=%llu\n",
            inode->i_ino, (unsigned long long)df->fh);
  }
  mutex_unlock(&di->wb_lock);
  /* CLOSE is fire-and-forget through the bounded queue: close(2) must not
   * wait for a server round trip (tmp semantics; an overflowed queue is
   * reaped by the mount lease).  Frames still borrowing the handle either
   * complete first or get ESTALE and reopen a private writeback handle. */
  /* B03 O_TMPFILE -> linkat -> close ordering: if a local J_LINK raised
   * i_nlink > 0 on the client, wait for that journal sequence to reach the
   * server before queueing CLOSE(8), so the server never sees nlink==0 +
   * handles==0 and reaps the unnamed inode ahead of J_LINK. */
  if (!parked &&
      (s64)READ_ONCE(di->create_seq) >
       atomic64_read(&DTFS_SB(inode->i_sb)->journal_applied))
   (void)dtfs_meta_gate_until(inode, jiffies + msecs_to_jiffies(30000));
  if (!parked)
   dtfs_queue_close(inode, df->fh);
 }
 if (!atomic_read(&di->open_refs)) {
  dtfs_wb_release_idle_fh(inode);
  dtfs_clean_lru_touch(inode);
 }
 if (df->counted_open)
  dtfs_open_files_release(sbi);
 kfree(df);
 dtfs_unreserve(DTFS_SB(inode->i_sb),sizeof(*df));
 file->private_data = NULL;
 return 0;
}
/* A1: O_DIRECT is swallowed at the VFS boundary.  Both directions run through
 * the page cache; the application buffer alignment no longer matters and the
 * old alignment EINVAL is gone.  F_GETFL still shows O_DIRECT to the app. */
static ssize_t dtfs_read_iter(struct kiocb *iocb, struct iov_iter *to)
{
 struct dtfs_sb *sbi = DTFS_SB(file_inode(iocb->ki_filp)->i_sb);
 int qret;

 qret = dtfs_qos_pace_io(sbi, false, iov_iter_count(to), jiffies + DTFS_TIMEOUT);
 if (qret)
  return qret;
 iocb->ki_flags &= ~IOCB_DIRECT;
 return generic_file_read_iter(iocb, to);
}
/* A4: write(2) lands in the page cache and returns; dirty pages are sent by
 * dtfs_writepages under the dirty-age worker.  O_APPEND and IOCB_DSYNC are
 * handled by generic_file_write_iter (local i_size / dtfs_fsync). */
static ssize_t dtfs_write_iter(struct kiocb *iocb, struct iov_iter *from)
{
 struct inode *inode = file_inode(iocb->ki_filp);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 size_t want = iov_iter_count(from);
 ssize_t wret;
 int qret;

 this_cpu_inc(sbi->hot->write_enter);
 if (sb_rdonly(inode->i_sb))
  return -EROFS;
 qret = dtfs_hard_dirty_admit(sbi, want);
 if (qret)
  return qret;
 qret = dtfs_quota_check_bytes(sbi, want);
 if (qret)
  return qret;
 qret = dtfs_qos_pace_io(sbi, true, want, jiffies + DTFS_TIMEOUT);
 if (qret)
  return qret;
 iocb->ki_flags &= ~IOCB_DIRECT;
 wret = generic_file_write_iter(iocb, from);
 if (wret > 0)
  atomic64_add(wret, &sbi->quota_used_bytes);
 return wret;
}
static int dtfs_fsync(struct file *file, loff_t start, loff_t end, int datasync)
{
 struct inode *inode = file_inode(file);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_file *df = file->private_data;
 int ret;

 /* P0 fix: a poisoned mapping (dirty_folio could not track its inode) must
  * be visible to fsync even in cache-first mode, where the barrier below is
  * deliberately skipped. Check the accumulated AS_EIO/AS_ENOSPC before any
  * early return; otherwise the "honest fatal" state would only exist in
  * dmesg. */
 ret = filemap_check_errors(inode->i_mapping);
 if (!ret)
  ret = xchg(&DTFS_I(inode)->async_err, 0);
 if (ret)
  return ret;
 /* Cache-first: fsync is a local barrier.  Dirty pages stay in the client
  * cache and drain to the server asynchronously (dirty-age worker); only
  * cache-budget pressure waits on the server.  Power loss may drop recent
  * writes by design (user directive). */
 if (dtfs_cache_first(sbi)) {
  dtfs_mtime_flush(inode, false);
  return 0;
 }
 dtfs_mtime_flush(inode, false);
 /* G11 W2: the disk staging area must never weaken the durable barrier.
  * Upload the inode's staged bytes first (they predate every dirty page),
  * then the ordinary writeback; both must reach the server before the
  * FSYNC/checkpoint RPC.  A retryable upload failure surfaces as the same
  * bounded retryable errno the writeback barrier reports (no fake success). */
 dtfs_stage_barrier_begin(sbi);
 ret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
 if (!ret)
  ret = dtfs_writeback_sync(inode, start, end);
 dtfs_stage_barrier_end(sbi);
 if (ret)
  return ret;
 /* fsync=memory: the last WRITE frame's server acknowledgement already made
  * the data visible; the FSYNC barrier RPC (checkpoint/durable) is skipped.
  * In shared mode with split data channel, still send DTFS_BARRIER_FLUSH so
  * clientd commits metadata to server memory before returning. */
 if (sbi->has_data_channel && (!sbi->fsync_memory || !dtfs_is_single_writer(sbi))) {
  if (sbi->journal_initialized) {
   ret = dtfs_journal_sync(sbi);
   if (ret)
    return ret;
  }
  ret = dtfs_data_barrier(sbi, inode->i_ino, DTFS_BARRIER_FLUSH, 0);
  if (ret)
   return ret;
 }
 if (sbi->fsync_memory)
  return 0;
 return dtfs_empty(inode, DTFS_FSYNC, df ? df->fh : 0);
}
/* ---- B01 sparse-hole: written-extent map -------------------------------
 * One bitmap per 1 MiB chunk (DTFS_EXT_CHUNK_*, dtfs.h), one bit per page.
 * Every helper takes di->ext_lock; nobody calls them with a page lock held
 * in a way that closes a lock cycle (they take no page or inode lock), and
 * allocations use GFP_NOFS because the write path that updates them runs
 * inside the writeback recursion guard.
 */
static struct dtfs_ext_chunk *dtfs_ext_chunk_locked(struct dtfs_inode *di,
                                                    unsigned long idx,
                                                    bool create)
{
 struct dtfs_ext_chunk *chunk = xa_load(&di->ext_chunks, idx);
 void *old;

 if (chunk || !create)
  return chunk;
 chunk = kzalloc(sizeof(*chunk), GFP_NOFS | __GFP_NORETRY);
 if (!chunk)
  return NULL;
 old = xa_store(&di->ext_chunks, idx, chunk, GFP_NOFS);
 if (xa_err(old)) {
  kfree(chunk);
  return NULL;
 }
 return chunk;
}

static unsigned long dtfs_ext_chunk_index(u64 pgno)
{
 return (unsigned long)((pgno << PAGE_SHIFT) >> DTFS_EXT_CHUNK_SHIFT);
}

static u32 dtfs_ext_page_bit(u64 pgno)
{
 return (u32)(pgno & (u64)(DTFS_EXT_CHUNK_PAGES - 1));
}

static bool dtfs_ext_page_test_locked(struct dtfs_inode *di, u64 pgno)
{
 struct dtfs_ext_chunk *chunk =
  xa_load(&di->ext_chunks, dtfs_ext_chunk_index(pgno));

 return chunk && test_bit(dtfs_ext_page_bit(pgno), chunk->bits);
}

static void dtfs_ext_page_set_locked(struct dtfs_inode *di, u64 pgno)
{
 struct dtfs_ext_chunk *chunk =
  dtfs_ext_chunk_locked(di, dtfs_ext_chunk_index(pgno), true);

 if (!chunk) {
  /* Mapping this page failed: the map no longer describes the file, so
  * SEEK must not use it to declare a hole.  The conservative server
  * answer takes over until the next reset. */
  WRITE_ONCE(di->ext_degraded, true);
  return;
 }
 if (!test_and_set_bit(dtfs_ext_page_bit(pgno), chunk->bits))
  di->ext_data_pages++;
}

static void dtfs_ext_page_clear_locked(struct dtfs_inode *di, u64 pgno)
{
 unsigned long idx = dtfs_ext_chunk_index(pgno);
 struct dtfs_ext_chunk *chunk = xa_load(&di->ext_chunks, idx);

 if (!chunk)
  return;
 if (test_and_clear_bit(dtfs_ext_page_bit(pgno), chunk->bits) &&
     di->ext_data_pages)
  di->ext_data_pages--;
 if (bitmap_empty(chunk->bits, DTFS_EXT_CHUNK_PAGES)) {
  xa_erase(&di->ext_chunks, idx);
  kfree_rcu(chunk, rcu);
 }
}

/* B07 (peer ruling: ext4 allocated-blocks caliber): st_blocks of an
 * authoritative inode is the allocated extent footprint -- written pages
 * plus fallocate-marked ranges, punched holes removed, truncate-grown holes
 * not counted (page-granular, 8 x 512B blocks per page).  Non-authoritative
 * inodes keep the historical size-based value until their map becomes
 * authoritative (create / truncate-to-zero). */
/* B07 review fix: authority and the page count are read under ONE lock, so
 * a concurrent degrade (chunk-map allocation failure) cannot slip between a
 * check and the value it guards -- that window could write i_blocks = 0 for
 * a file full of data, and the degraded state is permanent.  The caliber
 * only applies to exclusive mounts: on a shared claim another writer can
 * change the file behind the local map, so the size/server value wins. */
static bool dtfs_inode_alloc_blocks(struct inode *inode, u64 *blocks)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);
 bool authoritative;

 mutex_lock(&di->ext_lock);
 authoritative = dtfs_is_single_writer(sbi) &&
   di->ext_authoritative && !di->ext_degraded;
 if (authoritative && blocks)
  *blocks = di->ext_data_pages << (PAGE_SHIFT - 9);
 mutex_unlock(&di->ext_lock);
 return authoritative;
}

static void dtfs_ext_blocks_sync(struct inode *inode)
{
 u64 blocks;

 if (dtfs_inode_alloc_blocks(inode, &blocks))
  inode->i_blocks = blocks;
}

/* Mark [off, off+len) as data (ext4 block granularity: the bitmap is
 * page-granular, so a partially written page counts as data exactly like a
 * partially written 4 KiB block on ext4). */
/* B01 truncate-regrow read closure: true when the written-extent map is
 * authoritative for this inode and the given page was never written since
 * the reset (created empty / truncated to zero) -- the page is a hole and
 * MUST be answered as zeros locally.  Answering from the server instead
 * resurrects pre-truncate bytes until the asynchronous journal SETATTR has
 * been applied (gate B01 truncate.parity regrow_sha: DTFS returned the old
 * 64 KiB file's first 8 KiB after truncate(0)->truncate(8 KiB), byte for
 * byte, even with sync before the read). */
static bool dtfs_ext_authoritative_hole(struct inode *inode, pgoff_t index)
{
 struct dtfs_inode *di = DTFS_I(inode);
 bool hole;

 mutex_lock(&di->ext_lock);
 hole = di->ext_authoritative && !di->ext_degraded &&
        !dtfs_ext_page_test_locked(di, (u64)index);
 mutex_unlock(&di->ext_lock);
 return hole;
}

static int dtfs_ext_mark(struct inode *inode, loff_t off, loff_t len)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 pg, last, prev_pages;
 bool sync_blocks = false;
 u64 blocks = 0;
 int ret = 0;

 if (len <= 0 || off < 0 || off > MAX_LFS_FILESIZE - len)
  return -EINVAL;
 pg = (u64)off >> PAGE_SHIFT;
 last = (u64)(off + len - 1) >> PAGE_SHIFT;
 if (pg == last) {
  struct dtfs_ext_chunk *chunk;

  rcu_read_lock();
  chunk = xa_load(&di->ext_chunks, dtfs_ext_chunk_index(pg));
  if (chunk && test_bit(dtfs_ext_page_bit(pg), chunk->bits) &&
      !READ_ONCE(di->ext_degraded)) {
   rcu_read_unlock();
   return 0;
  }
  rcu_read_unlock();
 }
 mutex_lock(&di->ext_lock);
 prev_pages = di->ext_data_pages;
 for (; pg <= last; pg++)
  dtfs_ext_page_set_locked(di, pg);
 if (di->ext_degraded)
  ret = -ENOMEM;
 if (di->ext_data_pages != prev_pages) {
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

  if (dtfs_is_single_writer(sbi) &&
      di->ext_authoritative && !di->ext_degraded) {
   blocks = di->ext_data_pages << (PAGE_SHIFT - 9);
   sync_blocks = true;
  }
 }
 mutex_unlock(&di->ext_lock);
 if (sync_blocks)
  inode->i_blocks = blocks;
 return ret;
}

static void dtfs_ext_clear(struct inode *inode, loff_t off, loff_t len)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 pg, last;

 if (len <= 0 || off < 0 || off > MAX_LFS_FILESIZE - len)
  return;
 pg = (u64)off >> PAGE_SHIFT;
 last = (u64)(off + len - 1) >> PAGE_SHIFT;
 mutex_lock(&di->ext_lock);
 for (; pg <= last; pg++)
  dtfs_ext_page_clear_locked(di, pg);
 mutex_unlock(&di->ext_lock);
 dtfs_ext_blocks_sync(inode);
}

/* Drop the whole map.  authoritative=true is valid exactly when the file
 * holds no data any more (created empty / truncated to zero), because then
 * the empty map is a complete description of the file. */
static void dtfs_ext_reset(struct inode *inode, bool authoritative)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_ext_chunk *chunk;
 unsigned long idx = 0;

 mutex_lock(&di->ext_lock);
 while ((chunk = xa_find(&di->ext_chunks, &idx, ULONG_MAX, XA_PRESENT))) {
  xa_erase(&di->ext_chunks, idx);
  kfree_rcu(chunk, rcu);
  idx++;
 }
 WRITE_ONCE(di->ext_degraded, false);
 di->ext_authoritative = authoritative;
 di->ext_data_pages = 0;
 atomic_set(&di->fresh_write_pending, 0);
 mutex_unlock(&di->ext_lock);
 dtfs_ext_blocks_sync(inode);
}

/* Eviction (process context, no concurrent user): free every chunk. */
static void dtfs_ext_destroy(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_ext_chunk *chunk;
 unsigned long idx = 0;

 while ((chunk = xa_find(&di->ext_chunks, &idx, ULONG_MAX, XA_PRESENT))) {
  xa_erase(&di->ext_chunks, idx);
  kfree_rcu(chunk, rcu);
  idx++;
 }
}

/* Truncate-shrink: the file no longer holds data at or above newsize, so
 * those bits go; the page straddling the new EOF stays data, exactly like
 * the block straddling a non-block-aligned truncate on ext4. */
static void dtfs_ext_shrink(struct inode *inode, loff_t newsize)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_ext_chunk *chunk;
 u64 keep_pages;
 unsigned long idx;
 loff_t base;

 if (newsize <= 0) {
  dtfs_ext_reset(inode, true);
  return;
 }
 keep_pages = DIV_ROUND_UP((u64)newsize, PAGE_SIZE);
 idx = (unsigned long)(keep_pages >> (DTFS_EXT_CHUNK_SHIFT - PAGE_SHIFT));
 base = (loff_t)idx << DTFS_EXT_CHUNK_SHIFT;
 mutex_lock(&di->ext_lock);
 chunk = xa_load(&di->ext_chunks, (unsigned long)idx);
 if (chunk) {
  u64 first_clear = keep_pages - ((u64)base >> PAGE_SHIFT);

  if (first_clear < DTFS_EXT_CHUNK_PAGES) {
   /* B07: keep the allocated-page counter exact across the bulk clear. */
   di->ext_data_pages -= bitmap_weight(chunk->bits,
                                       DTFS_EXT_CHUNK_PAGES) -
                         (first_clear ?
                          bitmap_weight(chunk->bits,
                                        (u32)first_clear) : 0);
   bitmap_clear(chunk->bits, (u32)first_clear,
                DTFS_EXT_CHUNK_PAGES - (u32)first_clear);
  }
  if (bitmap_empty(chunk->bits, DTFS_EXT_CHUNK_PAGES)) {
   xa_erase(&di->ext_chunks, (unsigned long)idx);
   kfree_rcu(chunk, rcu);
  }
 }
 idx++;
 while ((chunk = xa_find(&di->ext_chunks, &idx, ULONG_MAX, XA_PRESENT))) {
  /* B07: whole chunks dropped past the new EOF leave the footprint too. */
  di->ext_data_pages -= bitmap_weight(chunk->bits, DTFS_EXT_CHUNK_PAGES);
  xa_erase(&di->ext_chunks, idx);
  kfree_rcu(chunk, rcu);
  idx++;
 }
 mutex_unlock(&di->ext_lock);
 dtfs_ext_blocks_sync(inode);
}

/* Move the bits of [src, src+len) to [dst, dst+len).  Used by the collapse
 * (dst < src) and insert (dst > src) fallocate emulation.  The windows have
 * equal length, so walking the source in the direction away from the
 * destination never overwrites a source bit that has not been read yet. */
static void dtfs_ext_move(struct inode *inode, loff_t src, loff_t dst,
                          loff_t len)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 src_pg, dst_pg, pages, i;

 if (len <= 0 || src == dst)
  return;
 src_pg = (u64)src >> PAGE_SHIFT;
 dst_pg = (u64)dst >> PAGE_SHIFT;
 pages = DIV_ROUND_UP((u64)len, PAGE_SIZE);
 mutex_lock(&di->ext_lock);
 if (dst_pg > src_pg) {
  for (i = pages; i-- > 0;) {
   bool bit = dtfs_ext_page_test_locked(di, src_pg + i);

   dtfs_ext_page_clear_locked(di, src_pg + i);
   if (bit)
    dtfs_ext_page_set_locked(di, dst_pg + i);
  }
 } else {
  for (i = 0; i < pages; i++) {
   bool bit = dtfs_ext_page_test_locked(di, src_pg + i);

   dtfs_ext_page_clear_locked(di, src_pg + i);
   if (bit)
    dtfs_ext_page_set_locked(di, dst_pg + i);
  }
 }
 mutex_unlock(&di->ext_lock);
 dtfs_ext_blocks_sync(inode);
}

/* Lowest data byte at or after off, within [off, end); -ENXIO when none. */
static loff_t dtfs_ext_first_data(struct inode *inode, loff_t off, loff_t end)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 pg = (u64)off >> PAGE_SHIFT;
 u64 limit = DIV_ROUND_UP((u64)end, PAGE_SIZE);
 loff_t found = -ENXIO;

 mutex_lock(&di->ext_lock);
 while (pg < limit) {
  unsigned long idx = dtfs_ext_chunk_index(pg);
  struct dtfs_ext_chunk *chunk = xa_load(&di->ext_chunks, idx);
  u32 hit;

  if (chunk) {
   hit = find_next_bit(chunk->bits, DTFS_EXT_CHUNK_PAGES,
                       dtfs_ext_page_bit(pg));
   if (hit < DTFS_EXT_CHUNK_PAGES) {
    loff_t pos = ((loff_t)idx << DTFS_EXT_CHUNK_SHIFT) +
                 ((loff_t)hit << PAGE_SHIFT);

    if (pos < end)
     found = max_t(loff_t, pos, off);
    break;
   }
  }
  pg = ((u64)idx + 1) << (DTFS_EXT_CHUNK_SHIFT - PAGE_SHIFT);
 }
 mutex_unlock(&di->ext_lock);
 return found;
}

/* Lowest hole byte at or after off, within [off, end]; end when the file
 * is data up to EOF (the [size, infinity) region is a hole by POSIX, and
 * ext4 answers i_size there). */
static loff_t dtfs_ext_first_hole(struct inode *inode, loff_t off, loff_t end)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 pg = (u64)off >> PAGE_SHIFT;
 u64 limit = DIV_ROUND_UP((u64)end, PAGE_SIZE);
 loff_t found = end;

 mutex_lock(&di->ext_lock);
 while (pg < limit) {
  unsigned long idx = dtfs_ext_chunk_index(pg);
  struct dtfs_ext_chunk *chunk = xa_load(&di->ext_chunks, idx);
  u32 hit;

  if (!chunk) {
   found = min_t(loff_t,
                 max_t(loff_t, off, (loff_t)idx << DTFS_EXT_CHUNK_SHIFT),
                 end);
   break;
  }
  hit = find_next_zero_bit(chunk->bits, DTFS_EXT_CHUNK_PAGES,
                           dtfs_ext_page_bit(pg));
  if (hit < DTFS_EXT_CHUNK_PAGES) {
   loff_t pos = ((loff_t)idx << DTFS_EXT_CHUNK_SHIFT) +
                ((loff_t)hit << PAGE_SHIFT);

   found = min_t(loff_t, max_t(loff_t, pos, off), end);
   break;
  }
  pg = ((u64)idx + 1) << (DTFS_EXT_CHUNK_SHIFT - PAGE_SHIFT);
 }
 mutex_unlock(&di->ext_lock);
 return found;
}

static loff_t dtfs_llseek(struct file *file, loff_t offset, int whence)
{
 struct inode *inode = file_inode(file);
 struct dtfs_file *df = file->private_data;
 __be64 value;
 size_t len;
 int ret;
 if (whence != SEEK_DATA && whence != SEEK_HOLE)
  return generic_file_llseek(file, offset, whence);
 if (offset < 0)
  return -EINVAL;
 {
  struct dtfs_inode *di = DTFS_I(inode);
  loff_t size = i_size_read(inode);

  if (offset >= size)
   return -ENXIO;
  /* B01 sparse-hole (W8 regression): answer from the written-extent map
   * when it is authoritative.  The old code answered from page-cache
   * presence, so hole pages populated by a pread() (zeros) counted as data
   * -- the gate's seek.data0_after_mid was 0 where ext4 says 524288.  A
   * read never marks data here; only write paths do. */
  if (di->ext_authoritative && !di->ext_degraded) {
   loff_t answer = whence == SEEK_DATA
                   ? dtfs_ext_first_data(inode, offset, size)
                   : dtfs_ext_first_hole(inode, offset, size);

   if (answer < 0)
    return -ENXIO;
   return vfs_setpos(file, answer, MAX_LFS_FILESIZE);
  }
 }
 /* Pre-existing inode (or a map that had to be degraded): the answer comes
  * from the server's conservative live-range contract (every byte below
  * EOF is data, EOF is the only hole) -- reporting a hole as data is safe
  * by POSIX, inventing one is not.  The old page-cache probe is gone even
  * here: readahead and pread()-populated hole pages are present in the
  * mapping but are not data, which is exactly the B01 defect; local writes
  * are covered by the extent map on the authoritative path. */
 ret = filemap_write_and_wait(inode->i_mapping);
 if (ret)
  return ret;
 ret = dtfs_rpc(inode->i_sb, DTFS_LSEEK, inode->i_ino, df ? df->fh : 0,
                offset, 0, whence, NULL, 0, &value, sizeof(value), &len);
 if (ret)
  return ret;
 if (len != sizeof(value) || be64_to_cpu(value) > MAX_LFS_FILESIZE)
  return -EPROTO;
 return vfs_setpos(file, be64_to_cpu(value), MAX_LFS_FILESIZE);
}
/* G11 W8 (B01 fallocate): client-side emulation for the modes the server
 * rejects (PUNCH_HOLE|KEEP_SIZE, ZERO_RANGE, COLLAPSE_RANGE, INSERT_RANGE;
 * ext4 supports all of them).  Runs under the caller's inode_lock and
 * invalidate_lock: page-cache writes carry the content to the server via
 * the normal dirty/page-writeback path, and the size change is pushed
 * through the journal (or a SETATTR(size) RPC) exactly like truncate. */
static int dtfs_pc_write(struct inode *inode, const void *buf, loff_t off,
                         loff_t len)
{
 struct address_space *mapping = inode->i_mapping;
 loff_t pos;

 for (pos = off; pos < off + len; pos += PAGE_SIZE) {
  pgoff_t idx = (pgoff_t)(pos >> PAGE_SHIFT);
  u32 page_off = (u32)(pos & ~PAGE_MASK);
  u32 n = (u32)min_t(loff_t, PAGE_SIZE - page_off, off + len - pos);
  struct page *page = grab_cache_page_write_begin(mapping, idx);
  void *addr;
  int rret;

  if (!page)
   return -ENOMEM;
  if (!PagePrivate(page)) {
   rret = dtfs_page_try_reserve(page);
   if (rret < 0) {
    unlock_page(page);
    put_page(page);
    return rret;
   }
  }
  addr = kmap_local_page(page);
  if (buf)
   memcpy((char *)addr + page_off, (const char *)buf + (pos - off), n);
  else
   memset((char *)addr + page_off, 0, n);
  kunmap_local(addr);
  flush_dcache_page(page);
  SetPageUptodate(page);
  set_page_dirty(page);
  unlock_page(page);
  put_page(page);
  atomic64_inc(&DTFS_I(inode)->write_gen);
  dtfs_disk_invalidate_block(inode->i_ino, pos & PAGE_MASK);
 }
 return 0;
}

static int dtfs_read_buffer(struct dtfs_sb *sbi, u64 ino, u64 fh, u64 offset,
                            u64 wgen, void *buffer, bool no_disk);
static int dtfs_read_buffer_until(struct dtfs_sb *sbi, u64 ino, u64 fh,
                                  u64 offset, u64 wgen, void *buffer,
                                  bool no_disk, unsigned long deadline);

static int dtfs_pc_read(struct inode *inode, void *buf, loff_t off, loff_t len)
{
 struct address_space *mapping = inode->i_mapping;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 loff_t pos;

 for (pos = off; pos < off + len; pos += PAGE_SIZE) {
  pgoff_t idx = (pgoff_t)(pos >> PAGE_SHIFT);
  u32 page_off = (u32)(pos & ~PAGE_MASK);
  u32 n = (u32)min_t(loff_t, PAGE_SIZE - page_off, off + len - pos);
  struct folio *folio = filemap_get_folio(mapping, idx);
  char *dst = (char *)buf + (pos - off);

  if (!IS_ERR(folio)) {
   void *addr = kmap_local_folio(folio, page_off);

   memcpy(dst, addr, n);
   kunmap_local(addr);
   folio_put(folio);
   continue;
  }
  /* Not cached: fetch this page through the ordinary read cohort (the
   * server still holds it). */
  {
   char *tmp = kmalloc(PAGE_SIZE, GFP_NOFS | __GFP_NOWARN);
   int ret;

   if (!tmp)
    return -ENOMEM;
   ret = dtfs_read_buffer(sbi, inode->i_ino, 0, pos & PAGE_MASK,
                          atomic64_read(&DTFS_I(inode)->write_gen), tmp,
                          false);
   if (ret) {
    kfree(tmp);
    return ret;
   }
   memcpy(dst, tmp + page_off, n);
   kfree(tmp);
  }
 }
 return 0;
}

static int dtfs_sync_size(struct inode *inode, loff_t newsize)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

 if (dtfs_journal_ok(sbi)) {
  struct dtfs_setattr jwire = {0};
  u8 jb[8 + sizeof(jwire) + 4];
  u64 jseq;

  jwire.size = cpu_to_be64(newsize);
  jwire.valid = cpu_to_be32(8);
  put_unaligned_be64(inode->i_ino, jb);
  memcpy(jb + 8, &jwire, sizeof(jwire));
  put_unaligned_be32(0, jb + 8 + sizeof(jwire));
  return dtfs_journal_append(sbi, DTFS_J_SETATTR, jb, sizeof(jb), &jseq);
 }
 {
  struct dtfs_setattr wire = {0};
  struct dtfs_stat stat;
  size_t reply_len = 0;
  int ret;

  wire.valid = cpu_to_be32(8);
  wire.size = cpu_to_be64(newsize);
  ret = dtfs_rpc(inode->i_sb, DTFS_SETATTR, inode->i_ino, 0, 0, 0, 0,
                 &wire, sizeof(wire), &stat, sizeof(stat), &reply_len);
  if (!ret && reply_len != sizeof(stat))
   ret = -EPROTO;
  return ret;
 }
}

static int dtfs_fallocate_emulate(struct file *file, int mode, loff_t offset,
                                  loff_t length)
{
 struct inode *inode = file_inode(file);
 struct address_space *mapping = inode->i_mapping;
 loff_t size = i_size_read(inode);
 int ret = 0;

 if (mode & (FALLOC_FL_COLLAPSE_RANGE | FALLOC_FL_INSERT_RANGE)) {
  bool insert = !!(mode & FALLOC_FL_INSERT_RANGE);
  loff_t tail_off = insert ? offset : offset + length;
  loff_t tail_len = size - tail_off;
  char *tail;

  if (offset + length > size || tail_len < 0)
   return -EINVAL;
  if (tail_len > (16 << 20))
   return -EOPNOTSUPP;
  tail = kvmalloc(max_t(loff_t, tail_len, 1), GFP_NOFS | __GFP_NOWARN);
  if (!tail)
   return -ENOMEM;
  if (tail_len) {
   ret = dtfs_pc_read(inode, tail, tail_off, tail_len);
   if (ret)
    goto out_free;
  }
  truncate_inode_pages_range(mapping, offset, LLONG_MAX);
  atomic64_inc(&DTFS_I(inode)->write_gen);
  dtfs_dedup_invalidate_inode(inode);
  if (insert) {
   ret = dtfs_pc_write(inode, NULL, offset, length);
   if (!ret)
    ret = dtfs_pc_write(inode, tail, offset + length, tail_len);
   if (!ret) {
    i_size_write(inode, size + length);
    ret = dtfs_sync_size(inode, size + length);
   }
  } else {
   ret = dtfs_pc_write(inode, tail, offset, tail_len);
   if (!ret) {
    i_size_write(inode, size - length);
    ret = dtfs_sync_size(inode, size - length);
   }
  }
  if (!ret) {
   if (insert) {
    /* FALLOC_FL_INSERT_RANGE shifts the old tail right and leaves a
     * real hole where it was; the zero pages the emulation wrote into
     * that range are not data (ext4 keeps the inserted range a hole). */
    dtfs_ext_move(inode, offset, offset + length, tail_len);
    dtfs_ext_clear(inode, offset, length);
   } else {
    /* FALLOC_FL_COLLAPSE_RANGE drops [offset, offset+length) and
     * shifts the tail left; keep the tail's data/hole pattern exactly. */
    dtfs_ext_move(inode, offset + length, offset, tail_len);
    dtfs_ext_shrink(inode, size - length);
   }
   dtfs_touch_inode_local(inode);
  } else {
   DTFS_I(inode)->ext_degraded = true;
  }
out_free:
  kvfree(tail);
  return ret;
 }
 if ((mode & FALLOC_FL_PUNCH_HOLE) || (mode & FALLOC_FL_ZERO_RANGE)) {
  loff_t end = min_t(loff_t, offset + length, size);

  if (offset >= end)
   return 0;
  ret = dtfs_pc_write(inode, NULL, offset, end - offset);
  if (!ret) {
   if (mode & FALLOC_FL_PUNCH_HOLE)
    dtfs_ext_clear(inode, offset, end - offset);
   else
    dtfs_ext_mark(inode, offset, end - offset);
   dtfs_touch_inode_local(inode);
  } else {
   DTFS_I(inode)->ext_degraded = true;
  }
  return ret;
 }
 if (!mode || mode == FALLOC_FL_KEEP_SIZE) {
  /* Plain allocation: with KEEP_SIZE the size is untouched; otherwise the
   * file grows to offset+length exactly like ext4 (the new bytes read as
   * zeros through the sparse read path). */
  if (mode == FALLOC_FL_KEEP_SIZE || offset + length <= size)
   return 0;
  ret = dtfs_pc_write(inode, NULL, size, offset + length - size);
  if (ret)
   return ret;
  /* The emulation physically wrote zero pages over the extension, so the
   * bytes are data for SEEK (ext4 allocates blocks there too). */
  dtfs_ext_mark(inode, size, offset + length - size);
  i_size_write(inode, offset + length);
  ret = dtfs_sync_size(inode, offset + length);
  if (!ret)
   dtfs_touch_inode_local(inode);
  return ret;
 }
 return -EOPNOTSUPP;
}

static long dtfs_fallocate(struct file *file, int mode, loff_t offset, loff_t length)
{
 struct inode *inode = file_inode(file);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_file *df = file->private_data;
 loff_t size_before;
 unsigned int op;
 int ret;
 if (!df)
  return -EBADF;
 if (sb_rdonly(inode->i_sb))
  return -EROFS;
 if (offset < 0 || length <= 0 || offset > MAX_LFS_FILESIZE - length)
  return -EINVAL;
 if (mode & ~(FALLOC_FL_KEEP_SIZE | FALLOC_FL_PUNCH_HOLE |
              FALLOC_FL_ZERO_RANGE | FALLOC_FL_COLLAPSE_RANGE |
              FALLOC_FL_INSERT_RANGE))
  return -EOPNOTSUPP;
 /* POSIX / Linux VFS invariant: PUNCH_HOLE MUST be paired with KEEP_SIZE. */
 if ((mode & FALLOC_FL_PUNCH_HOLE) && !(mode & FALLOC_FL_KEEP_SIZE))
  return -EINVAL;
 ret = dtfs_acl_check_dentry(sbi, file->f_path.dentry, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 if (!(mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_COLLAPSE_RANGE))) {
  ret = dtfs_hard_dirty_admit(sbi, (u64)length);
  if (ret)
   return ret;
  ret = dtfs_quota_check_bytes(sbi, (u64)length);
  if (ret)
   return ret;
 }
 inode_lock(inode);
 /* PUNCH/ZERO only touch the range below the pre-call EOF; capture it once
  * the inode lock excludes concurrent size changes. */
 size_before = i_size_read(inode);
 down_write(&inode->i_mapping->invalidate_lock);
 ret = filemap_write_and_wait(inode->i_mapping);
 if (!ret) {
  if (mode & FALLOC_FL_PUNCH_HOLE)
   dtfs_stage_cancel_range(inode, offset, offset + length);
  unmap_mapping_range(inode->i_mapping, 0, 0, 0);
  ret = invalidate_inode_pages2(inode->i_mapping);
 }
 /* Release invalidate_lock before performing blocking network RPCs so
  * concurrent fault/reclaim sweeps never stall behind network RTTs. */
 up_write(&inode->i_mapping->invalidate_lock);
 if (!ret && sbi->journal_initialized) {
  u64 cseq = READ_ONCE(DTFS_I(inode)->create_seq);
  if (cseq && atomic64_read(&sbi->journal_applied) < (s64)cseq)
   ret = dtfs_journal_sync(sbi);
 }
 if (!ret && sbi->has_data_channel) {
  if (sbi->journal_initialized)
   ret = dtfs_journal_sync(sbi);
  if (!ret)
   ret = dtfs_data_barrier(sbi, inode->i_ino, DTFS_BARRIER_FLUSH, 0);
 }
 if (!ret) {
  u64 ffh = df->fh;

  if (!ffh)
   ret = dtfs_wb_ensure(inode, &ffh);
  op = (sbi->caps_done && (sbi->caps_granted & DTFS_CAP_FALLOCATE)) ?
       DTFS_FALLOCATE : DTFS_FALLOC;
  if (!ret)
   ret = dtfs_rpc(inode->i_sb, op, inode->i_ino, ffh, offset, length,
                  mode, NULL, 0, NULL, 0, NULL);
  if (ret == -ENOSYS && op == DTFS_FALLOCATE)
   ret = dtfs_rpc(inode->i_sb, DTFS_FALLOC, inode->i_ino, ffh, offset, length,
                  mode, NULL, 0, NULL, 0, NULL);
  if (ret == -EOPNOTSUPP)
   ret = dtfs_fallocate_emulate(file, mode, offset, length);
  if (!ret && sbi->has_data_channel)
   (void)dtfs_data_barrier(sbi, inode->i_ino, DTFS_BARRIER_INVALIDATE, 0);
 }
 down_write(&inode->i_mapping->invalidate_lock);
 if (!ret) {
  unmap_mapping_range(inode->i_mapping, 0, 0, 0);
  (void)invalidate_inode_pages2(inode->i_mapping);
  atomic_set(&DTFS_I(inode)->fresh_write_pending, 0);
  {
   loff_t span = min_t(loff_t, offset + length, size_before) - offset;

   if (span > 0) {
    if (mode & FALLOC_FL_PUNCH_HOLE)
     dtfs_ext_clear(inode, offset, span);
    else if (mode & FALLOC_FL_ZERO_RANGE)
     dtfs_ext_mark(inode, offset, span);
   }
  }
  if (!(mode & (FALLOC_FL_PUNCH_HOLE | FALLOC_FL_COLLAPSE_RANGE |
                FALLOC_FL_INSERT_RANGE))) {
   u64 alloc_end = (u64)offset + (u64)length;

   if (alloc_end > (u64)inode->i_blocks * 512ULL)
    inode->i_blocks = DIV_ROUND_UP_ULL(alloc_end, 512);
   dtfs_ext_mark(inode, offset, length);
  }
  dtfs_bump_write_gen(inode);
  dtfs_dedup_invalidate_inode(inode);
  if (dtfs_local_dir_fastpath(sbi)) {
   if (!(mode & FALLOC_FL_KEEP_SIZE) &&
       (loff_t)(offset + length) > i_size_read(inode))
    i_size_write(inode, offset + length);
   dtfs_touch_inode_local(inode);
  }
 }
 up_write(&inode->i_mapping->invalidate_lock);
 if (!ret && !dtfs_local_dir_fastpath(sbi))
  ret = dtfs_refresh(inode);
 inode_unlock(inode);
 return ret;
}
/* FICLONE/FICLONERANGE.  The server CLONE(38) is a whole-file reflink: source
 * inode and handle travel in the request header, the destination pair in the
 * payload, and the reply is empty.  Only an exact whole-file clone is
 * supported; everything else returns -EOPNOTSUPP so callers (cp with
 * --reflink=auto) fall back to a plain copy. */
static loff_t dtfs_remap_file_range(struct file *file_in, loff_t pos_in,
 struct file *file_out, loff_t pos_out, loff_t len, unsigned int remap_flags)
{
 struct inode *inode_in = file_inode(file_in);
 struct inode *inode_out = file_inode(file_out);
 struct dtfs_sb *sbi = DTFS_SB(inode_in->i_sb);
 struct dtfs_file *df_in = file_in->private_data;
 struct dtfs_file *df_out = file_out->private_data;
 struct dtfs_clone_request request;
 struct timespec64 now;
 size_t reply_len;
 loff_t size;
 loff_t ret;
 u64 server_blocks = 0;
 u64 fh_in = df_in ? df_in->fh : 0;
 u64 fh_out = df_out ? df_out->fh : 0;
 u64 opened_in = 0, opened_out = 0;
 if (remap_flags & ~(REMAP_FILE_DEDUP | REMAP_FILE_CAN_SHORTEN))
  return -EINVAL;
 if (remap_flags & REMAP_FILE_DEDUP)
  return -EOPNOTSUPP;
 if (inode_in == inode_out)
  return -EINVAL;
 if (inode_in->i_sb != inode_out->i_sb)
  return -EXDEV;
 if (S_ISDIR(inode_in->i_mode) || S_ISDIR(inode_out->i_mode))
  return -EISDIR;
 if (!(file_in->f_mode & FMODE_READ) || !(file_out->f_mode & FMODE_WRITE))
  return -EBADF;
 if (!df_in || !df_out)
  return -EBADF;
 /* FICLONE passes len 0, meaning "clone to EOF" (fs/ioctl.c). */
 size = i_size_read(inode_in);
 if (len == 0)
  len = size - pos_in;
 if (pos_in < 0 || pos_out < 0 || len < 0)
  return -EINVAL;
 if (pos_in || pos_out || len != size)
  return -EOPNOTSUPP;
 /* The capability gate precedes any empty-source handling: without CLONE
  * capability the caller must see EOPNOTSUPP and fall back to a plain copy
  * (cp --reflink=always errors, --reflink=auto copies) even when the source
  * is empty.  An empty source (len == 0 == size) is NOT a local no-op:
  * FICLONE means "replace the destination with the source", so the request
  * still goes to the server, which publishes a zero-length clone over an
  * empty destination and answers EBUSY when the destination already holds
  * data (WIRE.md "CLONE errno 契约").  Never truncate the destination here:
  * the COW and page-invalidation semantics belong to the server. */
 if (!(sbi->caps_granted & DTFS_CAP_CLONE))
  return -EOPNOTSUPP;
 inode_lock(inode_out);
 /* Local-first opens carry no server handle: the server CLONE(38) requires
  * one per side, so open them by ino now -- after the CREATE gate, since a
  * locally created ino must exist server-side first (FICLONE in A21/RBS). */
 if (!fh_in) {
  __be64 h;
  size_t hl = 0;

  ret = dtfs_meta_gate(inode_in);
  if (!ret)
   ret = dtfs_rpc(inode_in->i_sb, DTFS_OPEN, inode_in->i_ino, 0, 0, 0,
                  O_RDONLY, NULL, 0, &h, sizeof(h), &hl);
  if (!ret && (hl != sizeof(h) || !be64_to_cpu(h)))
   ret = -EPROTO;
  if (ret)
   goto out_unlock;
  opened_in = be64_to_cpu(h);
  fh_in = opened_in;
 }
 if (!fh_out) {
  __be64 h;
  size_t hl = 0;

  ret = dtfs_meta_gate(inode_out);
  if (!ret)
   ret = dtfs_rpc(inode_out->i_sb, DTFS_OPEN, inode_out->i_ino, 0, 0, 0,
                  O_WRONLY, NULL, 0, &h, sizeof(h), &hl);
  if (!ret && (hl != sizeof(h) || !be64_to_cpu(h)))
   ret = -EPROTO;
  if (ret)
   goto out_unlock;
  opened_out = be64_to_cpu(h);
  fh_out = opened_out;
 }
 /* The SERVER clones its own copy of the SOURCE inode: under cache-first,
  * writes issued moments ago may still be local, and cloning without this
  * barrier would create a snapshot missing them (read-your-writes). */
 ret = dtfs_stage_sync_inode(inode_in, 0, LLONG_MAX, 0);
 if (!ret)
  ret = filemap_write_and_wait(inode_in->i_mapping);
 if (ret)
  goto out_unlock;
 /* Locally dirty pages would be replaced server-side without ever reaching
  * the server; flush them and drop the cached copy before the reflink. */
 ret = filemap_write_and_wait(inode_out->i_mapping);
 if (!ret) {
  down_write(&inode_out->i_mapping->invalidate_lock);
  unmap_mapping_range(inode_out->i_mapping, 0, 0, 0);
  ret = invalidate_inode_pages2(inode_out->i_mapping);
  up_write(&inode_out->i_mapping->invalidate_lock);
 }
 if (ret)
  goto out_unlock;
 if (sbi->journal_initialized) {
  u64 c_in = READ_ONCE(DTFS_I(inode_in)->create_seq);
  u64 c_out = READ_ONCE(DTFS_I(inode_out)->create_seq);
  u64 need = max(c_in, c_out);
  if (need && atomic64_read(&sbi->journal_applied) < (s64)need) {
   ret = dtfs_journal_sync(sbi);
   if (ret)
    goto out_unlock;
  }
 }
 if (sbi->has_data_channel) {
  if (sbi->journal_initialized) {
   ret = dtfs_journal_sync(sbi);
   if (ret)
    goto out_unlock;
  }
  ret = dtfs_data_barrier(sbi, inode_in->i_ino, DTFS_BARRIER_FLUSH, 0);
  if (ret)
   goto out_unlock;
  ret = dtfs_data_barrier(sbi, inode_out->i_ino, DTFS_BARRIER_INVALIDATE, 0);
  if (ret)
   goto out_unlock;
 }
 request.dst_ino = cpu_to_be64(inode_out->i_ino);
 request.dst_fh = cpu_to_be64(fh_out);
 ret = dtfs_rpc(inode_in->i_sb, DTFS_CLONE, inode_in->i_ino, fh_in,
                0, 0, 0, &request, sizeof(request), NULL, 0, &reply_len);
 if (ret)
  goto out_unlock;
 if (reply_len) {
  ret = -EPROTO;
  goto out_unlock;
 }
 if (sbi->has_data_channel)
  (void)dtfs_data_barrier(sbi, inode_out->i_ino, DTFS_BARRIER_INVALIDATE, 0);
 /* The clone replaced the destination's whole content: bump its rcache
  * generation (a fault enqueued from now on must not accept a pre-clone
  * block) and drop the node-level blocks/provenance for it.  Clone is a
  * management path, so the physical sweep is not a hot-path cost. */
 atomic64_inc(&DTFS_I(inode_out)->write_gen);
 dtfs_dedup_invalidate_inode(inode_out);
 /* B01 sparse-hole: the server replaced the whole destination, so the
  * local written-extent map no longer describes it; drop it and fall back
  * to the server LSEEK answer until a local truncate-to-zero re-establishes
  * authority. */
 dtfs_ext_reset(inode_out, false);
 /* The server replaced the whole destination; mirror the result locally so
  * the local-authority getattr path reports it immediately.  The CLONE reply
  * carries no size, and the `size` snapshot above was read before the RPC
  * while the server clones under its inode locks; a concurrent append or
  * truncate in between makes the server copy differ from that snapshot.
  * Comparing the final source i_size alone cannot see an append that is
  * truncated back before this point, so always refresh: take the
  * destination size from a server GETATTR and apply it verbatim -- after a
  * successful clone the server value is authoritative, bypassing
  * dtfs_apply_stat's "keep the larger local size" rule for stale replies.
  * This costs one extra RTT per clone, not on any write/read hot path.  A
  * failed refresh never fails the clone (already applied server-side): the
  * snapshot above is the fallback. */
 {
  u8 response[sizeof(struct dtfs_stat) + sizeof(__be64)];
  struct dtfs_stat *stat = (struct dtfs_stat *)response;
  u64 server_size;

  reply_len = 0;
  if (!dtfs_rpc(inode_in->i_sb, DTFS_GETATTR, inode_out->i_ino, 0, 0,
                0, 1, NULL, 0, response, sizeof(response), &reply_len) &&
      reply_len == sizeof(response) &&
      be64_to_cpu(stat->ino) == inode_out->i_ino) {
   server_size = be64_to_cpu(stat->size);
   if (server_size <= MAX_LFS_FILESIZE)
    size = server_size;
   server_blocks = get_unaligned_be64(response + sizeof(*stat));
  }
 }
 i_size_write(inode_out, size);
 /* B07 review fix: the fetched GETATTR carries the server's allocated-block
  * count; use it for the non-authoritative destination instead of assuming
  * a dense file. */
 inode_out->i_blocks = server_blocks ? server_blocks :
   DIV_ROUND_UP_ULL(size, 512);
 now = current_time(inode_out);
 inode_set_mtime_to_ts(inode_out, now);
 inode_set_ctime_to_ts(inode_out, now);
 atomic64_inc(&sbi->ev_clone);
 ret = len;
out_unlock:
 if (opened_in)
  dtfs_queue_close(inode_in, opened_in);
 if (opened_out)
  dtfs_queue_close(inode_out, opened_out);
 inode_unlock(inode_out);
 return ret;
}

/* v0.3 FUSE v2 parity: copy_file_range fast path using DTFS_CLONE(38) for
 * whole-file copies into empty targets on the same superblock, falling back to
 * splice_copy_file_range otherwise. */
static ssize_t dtfs_copy_file_range(struct file *file_in, loff_t pos_in,
                                    struct file *file_out, loff_t pos_out,
                                    size_t len, unsigned int flags)
{
 struct inode *inode_in = file_inode(file_in);
 struct inode *inode_out = file_inode(file_out);
 struct dtfs_sb *sbi = DTFS_SB(inode_in->i_sb);

 if (flags)
  return -EINVAL;
 if (!len)
  return 0;
 if (inode_in->i_sb == inode_out->i_sb &&
     inode_in != inode_out &&
     pos_in == 0 && pos_out == 0 &&
     (loff_t)len == i_size_read(inode_in) &&
     i_size_read(inode_out) == 0 &&
     sbi->caps_done && (sbi->caps_granted & DTFS_CAP_CLONE)) {
  loff_t cloned = dtfs_remap_file_range(file_in, 0, file_out, 0,
                                        (loff_t)len, 0);
  if (cloned >= 0)
   return (ssize_t)cloned;
 }
 return splice_copy_file_range(file_in, pos_in, file_out, pos_out, len);
}

/* v0.3 FUSE v2 parity: distributed flock/POSIX record locks wired to
 * DTFS_LOCK(48) when DTFS_CAP_DIST_LOCK is granted; local VFS lock fallback
 * when not supported by the server. */
static int dtfs_dist_lock_rpc(struct file *filp, int cmd, struct file_lock *fl,
                              bool is_flock)
{
 struct inode *inode = file_inode(filp);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_file *df = filp->private_data;
 struct dtfs_lock_request req;
 struct dtfs_lock_reply rep;
 size_t rlen = 0;
 u64 start, length;
 u32 op = DTFS_LOCK_OP_SETLK;
 u32 ltype = DTFS_LOCK_TYPE_RD;
 u32 lflags = 0;
 int ret;

 if (!sbi->caps_done || !(sbi->caps_granted & DTFS_CAP_DIST_LOCK))
  return -EOPNOTSUPP;
 if (sbi->journal_initialized) {
  u64 cseq = READ_ONCE(DTFS_I(inode)->create_seq);
  if (cseq && atomic64_read(&sbi->journal_applied) < (s64)cseq) {
   ret = dtfs_journal_sync(sbi);
   if (ret)
    return ret;
  }
 }
 if (is_flock) {
  op = DTFS_LOCK_OP_FLOCK;
  if (!(fl->fl_flags & FL_SLEEP))
   lflags |= DTFS_LOCK_F_NONBLOCK;
  start = 0;
  length = 0; /* 0 = to EOF */
 } else {
  if (IS_GETLK(cmd))
   op = DTFS_LOCK_OP_GETLK;
  else if (IS_SETLKW(cmd))
   op = DTFS_LOCK_OP_SETLKW;
  else {
   op = DTFS_LOCK_OP_SETLK;
   lflags |= DTFS_LOCK_F_NONBLOCK;
  }
  start = (u64)fl->fl_start;
  length = (fl->fl_end == OFFSET_MAX) ? 0ULL :
           (u64)(fl->fl_end - fl->fl_start + 1);
 }
 if (fl->fl_type == F_UNLCK)
  ltype = DTFS_LOCK_TYPE_UN;
 else if (fl->fl_type == F_WRLCK)
  ltype = DTFS_LOCK_TYPE_WR;
 else
  ltype = DTFS_LOCK_TYPE_RD;

 memset(&req, 0, sizeof(req));
 req.owner = cpu_to_be64((u64)(uintptr_t)fl->fl_owner ^ sbi->mount_id);
 req.start = cpu_to_be64(start);
 req.len = cpu_to_be64(length);
 req.pid = cpu_to_be32((u32)fl->fl_pid);
 req.op = cpu_to_be32(op);
 req.type = cpu_to_be32(ltype);
 req.flags = cpu_to_be32(lflags);

 ret = dtfs_rpc(inode->i_sb, DTFS_LOCK, inode->i_ino, df ? df->fh : 0,
                0, 0, 0, &req, sizeof(req), &rep, sizeof(rep), &rlen);
 if (dtfs_op_unsupported(ret) || ret == -EOPNOTSUPP)
  return -EOPNOTSUPP;
 if (ret)
  return ret;
 if (op == DTFS_LOCK_OP_GETLK && rlen == sizeof(rep)) {
  u32 rt = be32_to_cpu(rep.type);

  if (rt == DTFS_LOCK_TYPE_UN) {
   fl->fl_type = F_UNLCK;
  } else {
   u64 rlen_b = be64_to_cpu(rep.len);

   fl->fl_type = (rt == DTFS_LOCK_TYPE_WR) ? F_WRLCK : F_RDLCK;
   fl->fl_start = (loff_t)be64_to_cpu(rep.start);
   if (rlen_b == 0)
    fl->fl_end = OFFSET_MAX;
   else
    fl->fl_end = fl->fl_start + (loff_t)rlen_b - 1;
   fl->fl_pid = (pid_t)be32_to_cpu(rep.pid);
  }
 }
 return 0;
}

static int dtfs_flock(struct file *filp, int cmd, struct file_lock *fl)
{
 int ret;

 if (!(fl->fl_flags & FL_FLOCK))
  return -ENOLCK;
 ret = dtfs_dist_lock_rpc(filp, cmd, fl, true);
 if (ret == -EOPNOTSUPP)
  return locks_lock_file_wait(filp, fl);
 if (ret)
  return ret;
 return locks_lock_file_wait(filp, fl);
}

static int dtfs_lock(struct file *filp, int cmd, struct file_lock *fl)
{
 int ret;

 if (!(fl->fl_flags & FL_POSIX))
  return -ENOLCK;
 ret = dtfs_dist_lock_rpc(filp, cmd, fl, false);
 if (ret == -EOPNOTSUPP) {
  if (IS_GETLK(cmd)) {
   posix_test_lock(filp, fl);
   return 0;
  }
  return posix_lock_file(filp, fl, NULL);
 }
 if (ret)
  return ret;
 if (IS_GETLK(cmd))
  return 0;
 return posix_lock_file(filp, fl, NULL);
}
static int dtfs_iterate(struct file *file, struct dir_context *ctx)
{
 struct inode *inode = file_inode(file);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 /* READDIR_COOKIE(39): resume after the last entry's stable cookie instead
  * of its index in the name-sorted list.  The index cursor skips entries
  * that never moved when a concurrent create/remove lands between two
  * calls; a directory scan that misses a freshly built crate artifact makes
  * rustc report "can't find crate" (E0463).  The cap keeps an old server on
  * the legacy op. */
 bool ck = sbi->caps_done && (sbi->caps_granted & DTFS_CAP_READDIR_COOKIE);
 struct dtfs_slot *slot;
 size_t len, at;
 u32 count, i, namelen, kind;
 u64 ino;
 int ret;
 if (!dir_emit_dots(file, ctx))
  return 0;
 /* K-P0-1: directory snapshot mode assigns monotonic client-local cookies
  * that cannot survive snapshot invalidation on recalled/shared mounts; gate
  * snapshot iteration on single_writer so recalled/shared mounts use server
  * READDIR_COOKIE cleanly. */
 if (dtfs_journal_ok(sbi) && dtfs_is_single_writer(sbi)) {
  struct dtfs_inode *ldi = DTFS_I(inode);
  struct dtfs_dir_ent *ent;
  struct list_head *pos, *last;

  ret = dtfs_dir_ensure_snapshot(inode);
  if (ret)
   return ret;
  mutex_lock(&ldi->dir_snap_lock);
  /* A11-C4: resume the walk at the entry after the last one handed to
   * dir_emit() instead of rescanning the snapshot from its head.  The
   * list is cookie-ordered and append-only, and dir_gen changes on every
   * add/remove, so an unchanged generation + matching ctx->pos make the
   * successor of scan_hint exact; anything else falls back to the head
   * scan with the cookie skip.  The 4 KiB getdents buffer turns a
   * 1M-entry walk into 7813 calls; the head scan made that
   * O(N^2/entries_per_call) = 223 s measured (ext4 0.98 s). */
  if (ldi->scan_hint && ldi->scan_gen == ldi->dir_gen &&
      ldi->scan_cookie == ctx->pos)
   pos = ldi->scan_hint->next;
  else
   pos = ldi->dir_entries.next;
  last = pos->prev;
  while (pos != &ldi->dir_entries) {
   ent = list_entry(pos, struct dtfs_dir_ent, node);
   pos = pos->next;
   if (ent->cookie <= ctx->pos) {
    last = &ent->node;
    continue;
   }
   if (!dir_emit(ctx, ent->name, ent->len, ent->ino,
                 dtfs_type(be32_to_cpu(ent->stat.kind)) >> 12))
    break;
   ctx->pos = ent->cookie;
   last = &ent->node;
  }
  ldi->scan_hint = last;
  ldi->scan_cookie = ctx->pos;
  ldi->scan_gen = ldi->dir_gen;
  mutex_unlock(&ldi->dir_snap_lock);
  return 0;
 }
 {
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
  unsigned long deadline = jiffies + DTFS_TIMEOUT;
  unsigned int attempt = 0, max_attempts = max_t(unsigned int, 4U, sbi->slots_count + 2U);

  for (;;) {
   slot = dtfs_begin_op(inode->i_sb, ck ? DTFS_READDIR_COOKIE : DTFS_READDIR, deadline);
   if (IS_ERR(slot)) {
    ret = PTR_ERR(slot);
    if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
        ++attempt < max_attempts && time_before(jiffies, deadline)) {
     atomic64_inc(&sbi->ev_reconnect_retries);
     continue;
    }
    return ret;
   }
   ret = dtfs_exchange(sbi, slot,
                        ck ? DTFS_READDIR_COOKIE : DTFS_READDIR,
                        inode->i_ino, 0, ctx->pos - 2, DTFS_MAX_PAYLOAD, 0, 0, &len);
   if (!ret)
    break;
   dtfs_slot_put(sbi, slot);
   if (dtfs_transport_retryable(ret) && ++attempt < max_attempts &&
       time_before(jiffies, deadline)) {
    atomic64_inc(&sbi->ev_reconnect_retries);
    continue;
   }
   return ret;
  }
 }
 if (len < 4) {
  ret = -EPROTO;
  goto out;
 }
 count = get_unaligned_be32(slot->buffer);
 at = 4;
 for (i = 0; i < count; i++) {
  struct dtfs_stat *stat;
  const char *name;
  u64 cookie = 0;
  if (len - at < 4 + sizeof(*stat)) {
   ret = -EPROTO;
   break;
  }
  namelen = get_unaligned_be32(slot->buffer + at);
  at += 4;
  stat = slot->buffer + at;
  at += sizeof(*stat);
  if (ck) {
   if (len - at < 8) {
    ret = -EPROTO;
    break;
   }
   cookie = get_unaligned_be64(slot->buffer + at);
   at += 8;
  }
  if (!namelen || namelen > NAME_MAX || namelen > len - at) {
   ret = -EPROTO;
   break;
  }
  name = slot->buffer + at;
  if (memchr(name, 0, namelen) || memchr(name, '/', namelen)) {
   ret = -EPROTO;
   break;
  }
  ino = be64_to_cpu(stat->ino);
  kind = dtfs_type(be32_to_cpu(stat->kind)) >> 12;
  if (!ino || !kind) {
   ret = -EPROTO;
   break;
  }
  if (!dir_emit(ctx, name, namelen, ino, kind))
   break;
  if (ck)
   ctx->pos = cookie + 2;
  else
   ctx->pos++;
  at += namelen;
 }
out:
 dtfs_slot_put(DTFS_SB(inode->i_sb), slot);
 return ret;
}
/* Implicit timestamp updates from read(2)/write(2) are local only: A4
 * requires write() to return from memory, and a per-operation SETATTR RPC
 * costs a full RTT (plus a Nagle-delayed trailing segment).  Explicit
 * utimensat/setattr still reaches the server through dtfs_setattr. */
static int dtfs_update_time(struct inode *inode,int flags)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct timespec64 now = current_time(inode);
 if(flags&S_ATIME)inode_set_atime_to_ts(inode,now);
 if(flags&S_MTIME){
  spin_lock(&di->mtime_lock);
  inode_set_mtime_to_ts(inode,now);
  di->mtime_gen++;
  di->mtime_dirty = true;
  spin_unlock(&di->mtime_lock);
 }
 if(flags&S_CTIME)inode_set_ctime_to_ts(inode,now);
 if(flags&S_VERSION)inode_inc_iversion(inode);
 return 0;
}
static int dtfs_getattr(struct mnt_idmap *idmap, const struct path *path,
 struct kstat *stat, u32 request_mask, unsigned int flags)
{
 struct inode *inode = d_inode(path->dentry);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 loff_t local_size;
 struct timespec64 local_atime, local_mtime, local_ctime;
 ktime_t g0;
 bool timed, content_changed = false;
 int ret;
 if (dtfs_is_single_writer(sbi) && !READ_ONCE(DTFS_I(inode)->stale)) {
  /* Exclusive claim (not recalled): this mount is the single writer,
   * attributes are local (design §2.3).  No writeback barrier and no
   * GETATTR RPC.  The count counter lets the metadata lane prove stat is
   * not silently issuing RPCs.  The ns timing around generic_fillattr is
   * diagnostic only and off by default: on the 1M warm stat leg two
   * ktime_get() plus two atomic64 ops per stat cost ~3-5% of the whole
   * phase (A11-C4). */
  timed = READ_ONCE(dtfs_param_getattr_ns_stats);
  atomic64_inc(&sbi->ev_getattr_local);
  if (timed)
   g0 = ktime_get();
  generic_fillattr(idmap, request_mask, inode, stat);
  if (timed)
   atomic64_add(ktime_to_ns(ktime_sub(ktime_get(), g0)),
                &sbi->ev_getattr_local_ns);
  return 0;
 }
 local_size = i_size_read(inode);
 local_atime = inode_get_atime(inode);
 local_mtime = inode_get_mtime(inode);
 local_ctime = inode_get_ctime(inode);
 /* G11 W1: a locally created inode whose CREATE record has not reached the
  * server yet does not exist there.  Serving the in-memory attributes is the
  * read-your-writes contract (I-2) and keeps a stat issued right after
  * create from failing with ENOENT; once the record applies, this branch
  * goes quiet and the ordinary server refresh below takes over. */
 {
  struct dtfs_inode *di = DTFS_I(inode);
  u64 cseq = READ_ONCE(di->create_seq);

  if (di->ino_local && cseq && atomic64_read(&sbi->journal_applied) < cseq) {
   atomic64_inc(&sbi->ev_getattr_local);
   generic_fillattr(idmap, request_mask, inode, stat);
   return 0;
  }
 }
 atomic64_inc(&sbi->ev_getattr_rpc);
 {
  ktime_t g0 = ktime_get();

  /* No writeback barrier before stat: getattr must never turn into an I/O
   * barrier (an audit item; C4/C11).  Shared mode uses DTFS_GETATTR_FLAG_GEN
   * when available so even same-size/same-mtime remote overwrites invalidate
   * cached pages cleanly. */
  ret = dtfs_refresh_gen(inode, &content_changed);
  atomic64_add(ktime_to_ns(ktime_sub(ktime_get(), g0)),
               &sbi->ev_getattr_rpc_ns);
 }
 if (ret)
  return ret;
 if (content_changed)
  dtfs_invalidate_remote_content(inode, false);
 /* A remote value must not shrink locally dirtied/in-flight data, but a clean
  * inode in shared mode must observe remote truncates / smaller overwrites
  * (S3/FUSE) immediately (v0.3 P0-2). */
 if ((mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
      mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) &&
     i_size_read(inode) < local_size)
  i_size_write(inode, local_size);
 /* Implicit timestamp updates are local-only now; never let a stale remote
  * value move a newer local timestamp backwards. */
 {
  struct timespec64 cur_atime = inode_get_atime(inode);

  if (timespec64_compare(&local_atime, &cur_atime) > 0)
   inode_set_atime_to_ts(inode, local_atime);
 }
 if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
  struct timespec64 cur_mtime = inode_get_mtime(inode);
  struct timespec64 cur_ctime = inode_get_ctime(inode);

  if (timespec64_compare(&local_mtime, &cur_mtime) > 0)
   inode_set_mtime_to_ts(inode, local_mtime);
  if (timespec64_compare(&local_ctime, &cur_ctime) > 0)
   inode_set_ctime_to_ts(inode, local_ctime);
 }
 generic_fillattr(idmap, request_mask, inode, stat);
 return 0;
}
/* Speed-mode local setattr is an in-memory fast path; the same change must
 * also reach the server or it is lost the moment the inode is evicted and
 * re-fetched (or the mount is re-created).  Changes are queued in order and
 * written through by a work item; frames of up to DTFS_META_MAX_ITEMS ride
 * one META_BATCH(35) when the server grants the cap, a full queue or a
 * failed allocation counts (attr_sync_err) instead of blocking, and queue
 * order is the send order (single sender, see attr_sync_send_lock). */
#define DTFS_ATTR_SYNC_MAX 8192
#define DTFS_ATTR_SYNC_FRAME 16
/* Burst accumulation window: setattrs queue and drain in frames. */
#define DTFS_ATTR_SYNC_DELAY msecs_to_jiffies(20)
struct dtfs_attr_sync_req {
 struct list_head node;
 u64 ino;
 /* Claim epoch at enqueue: after a server restart ino numbers are reused,
  * so an entry stamped under the old epoch is dropped, not sent. */
 u64 epoch;
 u32 valid, mode, uid, gid;
 u64 atime_ns, mtime_ns;
 u8 retries;
};
static void dtfs_attr_sync_wire(const struct dtfs_attr_sync_req *req,
                                struct dtfs_setattr *wire)
{
 memset(wire, 0, sizeof(*wire));
 wire->valid = cpu_to_be32(req->valid);
 wire->mode = cpu_to_be32(req->mode);
 wire->uid = cpu_to_be32(req->uid);
 wire->gid = cpu_to_be32(req->gid);
 wire->atime_ns = cpu_to_be64(req->atime_ns);
 wire->mtime_ns = cpu_to_be64(req->mtime_ns);
}
static int dtfs_attr_sync_send_one(struct dtfs_sb *sbi,
                                   struct dtfs_attr_sync_req *req)
{
 struct dtfs_setattr wire;
 struct dtfs_stat stat;
 size_t len;
 int ret;
 dtfs_attr_sync_wire(req, &wire);
 ret = dtfs_rpc(sbi->sb, DTFS_SETATTR, req->ino, 0, 0, 0, 0, &wire,
                sizeof(wire), &stat, sizeof(stat), &len);
 if (!ret && len != sizeof(stat))
  ret = -EPROTO;
 /* A reaped inode has no observer left: the stale mode update is moot. */
 if (ret == -ENOENT)
  ret = 0;
 return ret;
}
/* Deliver one frame of changes.  Returns 0 when the frame reached the server
 * (per-item errnos in errs[], ENOENT normalised to 0), or a transport error
 * that the caller must answer by requeueing the whole frame in order. */
struct dtfs_attr_sync_frame_buf {
 struct dtfs_setattr wires[DTFS_ATTR_SYNC_FRAME];
 struct dtfs_meta_out items[DTFS_ATTR_SYNC_FRAME];
};
/* Errors that mean "the request never reached the server": worth a requeue
 * in the worker instead of counting the change as failed. */
static bool dtfs_attr_sync_transport_error(int ret)
{
 return ret == -ETIMEDOUT || ret == -ECONNRESET || ret == -EPIPE ||
        ret == -ENOTCONN || ret == -EAGAIN || ret == -ESHUTDOWN;
}
static int dtfs_attr_sync_send_frame(struct dtfs_sb *sbi,
                                     struct dtfs_attr_sync_req **reqs,
                                     unsigned int count, u32 *errs)
{
 struct dtfs_attr_sync_frame_buf *buf;
 unsigned int i;
 int ret;
 if (count == 1 || !sbi->meta_batch_ok)
  goto single;
 buf = kvmalloc(sizeof(*buf), GFP_NOFS | __GFP_NOWARN);
 if (!buf)
  goto single;
 for (i = 0; i < count; i++) {
  dtfs_attr_sync_wire(reqs[i], &buf->wires[i]);
  memset(&buf->items[i], 0, sizeof(buf->items[i]));
  buf->items[i].opcode = DTFS_SETATTR;
  buf->items[i].ino = reqs[i]->ino;
  buf->items[i].body = &buf->wires[i];
  buf->items[i].body_len = sizeof(buf->wires[i]);
 }
 ret = dtfs_meta_batch(sbi->sb, buf->items, count, errs);
 kvfree(buf);
 if (!ret) {
  for (i = 0; i < count; i++)
   if (errs[i] == ENOENT)
    errs[i] = 0;
  return 0;
 }
 if (!dtfs_wb_handle_error(ret))
  return ret;
single:
 for (i = 0; i < count; i++) {
  int one = dtfs_attr_sync_send_one(sbi, reqs[i]);

  if (one && dtfs_attr_sync_transport_error(one))
   return one;   /* frame failure: the worker requeues entry + tail */
  errs[i] = one ? (u32)-one : 0;
 }
 return 0;
}
/* Put @frame (count reqs) followed by the unsent @tail, in order, at the
 * front of the queue, ahead of anything enqueued while the send was in
 * flight, and make sure the worker runs again. */
static void dtfs_attr_sync_requeue(struct dtfs_sb *sbi,
                                   struct dtfs_attr_sync_req **frame,
                                   unsigned int count, struct list_head *tail)
{
 unsigned int pending = count, i;
 struct dtfs_attr_sync_req *rest, *tmp;

 if (READ_ONCE(sbi->attr_sync_stop)) {
  /* Teardown: never re-arm the canceled work on a dying sbi. */
  for (i = 0; i < count; i++) {
   atomic64_inc(&sbi->ev_attr_sync_err);
   kfree(frame[i]);
  }
  list_for_each_entry_safe(rest, tmp, tail, node) {
   list_del(&rest->node);
   atomic64_inc(&sbi->ev_attr_sync_err);
   kfree(rest);
  }
  return;
 }
 list_for_each_entry(rest, tail, node)
  pending++;
 spin_lock(&sbi->attr_sync_lock);
 list_splice(tail, &sbi->attr_sync_queue);
 for (i = count; i-- > 0; )
  list_add(&frame[i]->node, &sbi->attr_sync_queue);
 atomic_add(pending, &sbi->attr_sync_queued);
 spin_unlock(&sbi->attr_sync_lock);
 queue_delayed_work(system_unbound_wq, &sbi->attr_sync_work,
                    DTFS_ATTR_SYNC_DELAY);
}
/* Single-sender discipline: all SETATTRs reach the server in queue order,
 * serialized by attr_sync_send_lock.  The worker trylocks the lock (a flush
 * that owns it is already sending the same queue, so returning is safe);
 * a flush drains inline for at most DTFS_TIMEOUT and leaves anything unsent
 * queued, in order, for the worker. */
static void dtfs_attr_sync_drain_locked(struct dtfs_sb *sbi)
{
 unsigned long deadline = jiffies + DTFS_TIMEOUT;
 for (;;) {
  LIST_HEAD(local);
  spin_lock(&sbi->attr_sync_lock);
  list_splice_init(&sbi->attr_sync_queue, &local);
  atomic_set(&sbi->attr_sync_queued, 0);
  spin_unlock(&sbi->attr_sync_lock);
  if (list_empty(&local))
   return;
  while (!list_empty(&local)) {
   struct dtfs_attr_sync_req *frame[DTFS_ATTR_SYNC_FRAME];
   unsigned int count = 0, i;
   u32 errs[DTFS_ATTR_SYNC_FRAME];
   int ret;

   while (count < DTFS_ATTR_SYNC_FRAME && !list_empty(&local)) {
    struct dtfs_attr_sync_req *req =
     list_first_entry(&local, struct dtfs_attr_sync_req, node);

    list_del(&req->node);
    frame[count++] = req;
   }
   if (time_after(jiffies, deadline)) {
    /* Out of time (server unreachable): keep the unsent frame and
     * tail, in order, ahead of anything enqueued meanwhile. */
    atomic64_inc(&sbi->ev_attr_sync_err);
    dtfs_attr_sync_requeue(sbi, frame, count, &local);
    return;
   }
   ret = dtfs_attr_sync_send_frame(sbi, frame, count, errs);
   if (ret) {
    dtfs_attr_sync_requeue(sbi, frame, count, &local);
    return;
   }
   for (i = 0; i < count; i++) {
    if (errs[i])
     atomic64_inc(&sbi->ev_attr_sync_err);
    else
     atomic64_inc(&sbi->ev_attr_sync);
    kfree(frame[i]);
   }
  }
 }
}
static void dtfs_attr_sync_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(to_delayed_work(work), struct dtfs_sb,
                                    attr_sync_work);
 unsigned long deadline = jiffies + DTFS_TIMEOUT;

 if (!mutex_trylock(&sbi->attr_sync_send_lock))
  return;
 if (READ_ONCE(sbi->attr_sync_stop))
  goto out;
 for (;;) {
  LIST_HEAD(local);
  spin_lock(&sbi->attr_sync_lock);
  list_splice_init(&sbi->attr_sync_queue, &local);
  atomic_set(&sbi->attr_sync_queued, 0);
  spin_unlock(&sbi->attr_sync_lock);
  if (list_empty(&local))
   break;
  if (READ_ONCE(sbi->stopping)) {
   struct dtfs_attr_sync_req *req, *tmp;

   list_for_each_entry_safe(req, tmp, &local, node) {
    list_del(&req->node);
    kfree(req);
   }
   break;
  }
  while (!list_empty(&local)) {
   struct dtfs_attr_sync_req *frame[DTFS_ATTR_SYNC_FRAME];
   struct dtfs_attr_sync_req *keepq[DTFS_ATTR_SYNC_FRAME];
   unsigned int count = 0, keep = 0, i;
   u32 errs[DTFS_ATTR_SYNC_FRAME];
   int ret;

   while (count < DTFS_ATTR_SYNC_FRAME && !list_empty(&local)) {
    struct dtfs_attr_sync_req *req =
     list_first_entry(&local, struct dtfs_attr_sync_req, node);

    list_del(&req->node);
    if (READ_ONCE(req->epoch) != READ_ONCE(sbi->claim_epoch)) {
     /* Stamped before a server restart: the ino may name a different
      * file now, so this change is dropped rather than mistargeted. */
     atomic64_inc(&sbi->ev_attr_sync_err);
     kfree(req);
     continue;
    }
    frame[count++] = req;
   }
   if (!count)
    continue;
   /* Per-frame latch/budget check: cancel_delayed_work_sync must not wait
    * behind one run walking the whole queue (up to DTFS_ATTR_SYNC_MAX
    * entries at one RPC deadline each) against a stalled transport.  The
    * frame and its unsent tail go back in queue order; once the flush has
    * latched attr_sync_stop the requeue helper drops them (counted),
    * exactly like the drain_locked deadline path. */
   if (READ_ONCE(sbi->attr_sync_stop) ||
       time_after_eq(jiffies, deadline)) {
    mutex_unlock(&sbi->attr_sync_send_lock);
    dtfs_attr_sync_requeue(sbi, frame, count, &local);
    return;
   }
   ret = dtfs_attr_sync_send_frame(sbi, frame, count, errs);
   if (ret) {
    /* Transport failure (server restart, EAGAIN).  Stop the run and
     * put the frame's still-retryable entries back at the head, the
     * unsent tail behind them, both ahead of anything enqueued while
     * the frame was in flight: a newer change must never overtake an
     * older one, or the server would briefly hold the older value. */
    for (i = 0; i < count; i++) {
     if (frame[i]->retries++ < 2) {
      keepq[keep++] = frame[i];
     } else {
      atomic64_inc(&sbi->ev_attr_sync_err);
      kfree(frame[i]);
     }
    }
    mutex_unlock(&sbi->attr_sync_send_lock);
    /* Requeue the unsent tail even when every frame entry exhausted its
     * retries; dropping the tail here leaked it and lost changes. */
    dtfs_attr_sync_requeue(sbi, keepq, keep, &local);
    return;
   }
   for (i = 0; i < count; i++) {
    if (errs[i])
     atomic64_inc(&sbi->ev_attr_sync_err);
    else
     atomic64_inc(&sbi->ev_attr_sync);
    kfree(frame[i]);
   }
  }
 }
out:
 mutex_unlock(&sbi->attr_sync_send_lock);
}
/* K-P0-4: non-stopping drain for coherence recall / mode-shared transitions.
 * Flushes all queued attr updates in order WITHOUT latching attr_sync_stop so
 * later transitions back to single_writer keep write-through active. */
static void dtfs_attr_sync_drain(struct dtfs_sb *sbi)
{
 if (!sbi->attr_sync_initialized)
  return;
 flush_delayed_work(&sbi->attr_sync_work);
 mutex_lock(&sbi->attr_sync_send_lock);
 dtfs_attr_sync_drain_locked(sbi);
 mutex_unlock(&sbi->attr_sync_send_lock);
}
/* Teardown-only flush (called exclusively from dtfs_put_super): permanently
 * latches attr_sync_stop so nothing re-arms the work after sbi teardown. */
static void dtfs_attr_sync_flush(struct dtfs_sb *sbi)
{
 if (!sbi->attr_sync_initialized)
  return;
 /* Latch first: from here nothing requeues or re-arms the work after the
  * cancel below (that re-arm racing sbi teardown was a use-after-free). */
 WRITE_ONCE(sbi->attr_sync_stop, true);
 cancel_delayed_work_sync(&sbi->attr_sync_work);
 mutex_lock(&sbi->attr_sync_send_lock);
 dtfs_attr_sync_drain_locked(sbi);
 mutex_unlock(&sbi->attr_sync_send_lock);
}
/* Claim epoch moved (server restart): queued ino-addressed attribute writes
 * are no longer trustworthy, drop them. */
static void dtfs_attr_sync_reset(struct dtfs_sb *sbi)
{
 struct dtfs_attr_sync_req *req, *tmp;
 LIST_HEAD(local);
 if (!sbi->attr_sync_initialized)
  return;
 spin_lock(&sbi->attr_sync_lock);
 list_splice_init(&sbi->attr_sync_queue, &local);
 atomic_set(&sbi->attr_sync_queued, 0);
 spin_unlock(&sbi->attr_sync_lock);
 list_for_each_entry_safe(req, tmp, &local, node) {
  list_del(&req->node);
  atomic64_inc(&sbi->ev_attr_sync_err);
  kfree(req);
 }
}
static void dtfs_attr_sync_fill(struct dtfs_attr_sync_req *req, struct inode *inode,
                                const struct iattr *attr)
{
 u32 valid = 0;
 req->ino = inode->i_ino;
 req->retries = 0;
 req->mode = req->uid = req->gid = 0;
 req->atime_ns = req->mtime_ns = 0;
 if (attr->ia_valid & ATTR_MODE) {
  valid |= 1;
  req->mode = attr->ia_mode & 07777;
 }
 if (attr->ia_valid & ATTR_UID) {
  valid |= 2;
  req->uid = from_kuid(&init_user_ns, attr->ia_uid);
 }
 if (attr->ia_valid & ATTR_GID) {
  valid |= 4;
  req->gid = from_kgid(&init_user_ns, attr->ia_gid);
 }
 if (attr->ia_valid & ATTR_ATIME) {
  valid |= 16;
  req->atime_ns = timespec64_to_ns(&attr->ia_atime);
 }
 if (attr->ia_valid & ATTR_MTIME) {
  valid |= 32;
  req->mtime_ns = timespec64_to_ns(&attr->ia_mtime);
 }
 req->valid = valid;
 req->epoch = READ_ONCE(DTFS_SB(inode->i_sb)->claim_epoch);
}
/* Queue one change and return.  Never blocks and never sends synchronously:
 * queue order is the send order.  A full queue or a failed allocation means
 * the server has stalled; the change stays local and is counted
 * (attr_sync_err) rather than blocking the caller or breaking the order. */
static void dtfs_attr_sync_enqueue_guarded(struct dtfs_sb *sbi,
                                           struct inode *inode,
                                           const struct iattr *attr,
                                           bool check_gen, u64 snap_gen)
{
 struct dtfs_attr_sync_req *req;
 struct dtfs_inode *di = DTFS_I(inode);
 if (!sbi->attr_sync_initialized || READ_ONCE(sbi->stopping) ||
     READ_ONCE(sbi->attr_sync_stop))
  return;
 req = kmalloc(sizeof(*req), GFP_NOFS | __GFP_NOWARN);
 if (!req) {
  atomic64_inc(&sbi->ev_attr_sync_err);
  return;
 }
 dtfs_attr_sync_fill(req, inode, attr);
 spin_lock(&sbi->attr_sync_lock);
 if (check_gen && READ_ONCE(di->mtime_gen) != snap_gen) {
  req->valid &= ~32U;
  if (!req->valid) {
   spin_unlock(&sbi->attr_sync_lock);
   kfree(req);
   return;
  }
 }
 if (atomic_read(&sbi->attr_sync_queued) >= DTFS_ATTR_SYNC_MAX) {
  spin_unlock(&sbi->attr_sync_lock);
  kfree(req);
  atomic64_inc(&sbi->ev_attr_sync_err);
  return;
 }
 list_add_tail(&req->node, &sbi->attr_sync_queue);
 atomic_inc(&sbi->attr_sync_queued);
 spin_unlock(&sbi->attr_sync_lock);
 queue_delayed_work(system_unbound_wq, &sbi->attr_sync_work,
                    DTFS_ATTR_SYNC_DELAY);
}
static void dtfs_attr_sync_enqueue(struct dtfs_sb *sbi, struct inode *inode,
                                   const struct iattr *attr)
{
 dtfs_attr_sync_enqueue_guarded(sbi, inode, attr, false, 0);
}
static int dtfs_setattr(struct mnt_idmap *idmap, struct dentry *dentry, struct iattr *attr)
{
 struct inode *inode = d_inode(dentry);
 struct dtfs_setattr wire = {0};
 struct dtfs_stat stat;
 /* vfs_utimes() hands notify_change() a stack struct iattr that is only
  * partially initialised: ia_file is valid solely when ATTR_FILE is set.
  * Reading it unconditionally dereferences stack garbage (utimensat(2) on a
  * directory produced a bogus fh and EBADF). */
 struct dtfs_file *df = (attr->ia_valid & ATTR_FILE) && attr->ia_file
                        ? attr->ia_file->private_data : NULL;
 u32 valid = 0, rpc_flags=0;
 loff_t size_before = 0;
 size_t len;
 int ret;
 if (sb_rdonly(inode->i_sb))
  return -EROFS;
 ret = dtfs_acl_check_dentry(DTFS_SB(inode->i_sb), dentry, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 ret = setattr_prepare(idmap, dentry, attr);
 if (ret)
  return ret;
 if ((attr->ia_valid & ATTR_SIZE) && attr->ia_size > i_size_read(inode)) {
  ret = dtfs_quota_check_bytes(DTFS_SB(inode->i_sb),
                               (u64)(attr->ia_size - i_size_read(inode)));
  if (ret)
   return ret;
 }
 /* Speed mode（fsync=memory + 独占 claim）：除 SIZE 外的属性变更直接落在本地
  * inode，随后按序异步写穿到服务端（attr_sync 队列）；SIZE 涉及数据
  * truncate，仍走服务端。dpkg/tar 的 chmod/chown/utimes 因此零 RPC 等待，
  * 但服务端持久属性不会被 inode 回收/重挂载回退。 */
 if (((dtfs_local_dir_fastpath(DTFS_SB(inode->i_sb)) &&
       DTFS_SB(inode->i_sb)->fsync_memory) ||
      dtfs_journal_ok(DTFS_SB(inode->i_sb))) &&
     !(attr->ia_valid & ATTR_SIZE)) {
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
  struct dtfs_inode *di = DTFS_I(inode);
  u64 snap_gen = 0;

  /* Backward-compat fallback for pre-0.1.5 servers lacking DTFS_CAP_WRITE_MTIME:
   * drain any dirty/staged data before queueing an explicit mtime change so a
   * later delayed WRITE cannot overwrite it with server now_ns(). */
  if ((attr->ia_valid & ATTR_MTIME) && !dtfs_write_mtime_cap(sbi) &&
      (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
       mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
       dtfs_stage_inode_active(inode))) {
   int dret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
   if (!dret)
    dret = filemap_write_and_wait(inode->i_mapping);
   if (dret)
    return dret;
  }
  if (attr->ia_valid & ATTR_MODE)
   inode->i_mode = (inode->i_mode & S_IFMT) | (attr->ia_mode & 07777);
  if (attr->ia_valid & ATTR_UID)
   i_uid_write(inode, from_kuid(&init_user_ns, attr->ia_uid));
  if (attr->ia_valid & ATTR_GID)
   i_gid_write(inode, from_kgid(&init_user_ns, attr->ia_gid));
  if (attr->ia_valid & ATTR_ATIME)
   inode_set_atime_to_ts(inode, attr->ia_atime);
  if (attr->ia_valid & ATTR_MTIME) {
   spin_lock(&di->mtime_lock);
   inode_set_mtime_to_ts(inode, attr->ia_mtime);
   snap_gen = ++di->mtime_gen;
   di->mtime_dirty = false;
   spin_unlock(&di->mtime_lock);
  }
  inode_set_ctime_to_ts(inode, current_time(inode));
  atomic64_inc(&sbi->ev_setattr_local);
  if (dtfs_journal_ok(sbi)) {
   /* Ordered with the inode's CREATE: the journal carries the change. */
   struct dtfs_setattr jwire = {0};
   u8 jb[8 + sizeof(jwire) + 4];
   u32 jvalid = 0;
   u64 jseq = 0;
   int jret;

   if (attr->ia_valid & ATTR_MODE) {
    jvalid |= 1;
    jwire.mode = cpu_to_be32(attr->ia_mode & 07777);
   }
   if (attr->ia_valid & ATTR_UID) {
    jvalid |= 2;
    jwire.uid = cpu_to_be32(from_kuid(&init_user_ns, attr->ia_uid));
   }
   if (attr->ia_valid & ATTR_GID) {
    jvalid |= 4;
    jwire.gid = cpu_to_be32(from_kgid(&init_user_ns, attr->ia_gid));
   }
   if (attr->ia_valid & ATTR_ATIME) {
    jvalid |= 16;
    jwire.atime_ns = cpu_to_be64(timespec64_to_ns(&attr->ia_atime));
   }
   if (attr->ia_valid & ATTR_MTIME) {
    jvalid |= 32;
    jwire.mtime_ns = cpu_to_be64(timespec64_to_ns(&attr->ia_mtime));
   }
   jwire.valid = cpu_to_be32(jvalid);
   put_unaligned_be64(inode->i_ino, jb);
   memcpy(jb + 8, &jwire, sizeof(jwire));
   put_unaligned_be32(0, jb + 8 + sizeof(jwire));
   if (attr->ia_valid & ATTR_MTIME)
    jret = dtfs_journal_append_mtime(sbi, inode, snap_gen, false,
                                     jb, sizeof(jb), &jseq);
   else
    jret = dtfs_journal_append(sbi, DTFS_J_SETATTR, jb, sizeof(jb), &jseq);
   if (jret)
    return jret;
   if (jseq) {
    WRITE_ONCE(di->attr_seq, jseq);
    dtfs_journal_note_setattr(sbi, jseq);
   }
  } else {
   dtfs_attr_sync_enqueue_guarded(sbi, inode, attr,
                                  !!(attr->ia_valid & ATTR_MTIME), snap_gen);
  }
  return 0;
 }
 if ((attr->ia_valid & ATTR_SIZE) && dtfs_journal_ok(DTFS_SB(inode->i_sb))) {
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
  struct dtfs_setattr jwire = {0};
  u8 jb[8 + sizeof(jwire) + 4];
  u32 jvalid = 0;
  u64 jseq;
  int jret;
  loff_t old_size;

  ret = inode_newsize_ok(inode, attr->ia_size);
  if (ret)
   return ret;
  down_write(&inode->i_mapping->invalidate_lock);
  old_size = i_size_read(inode);
  if (attr->ia_size == 0) {
   /* K-P0-5: cancel local staging and discard/invalidate dirty pages BEFORE
    * sending DTFS_BARRIER_TRUNCATE(0) so concurrent writeback or staging
    * drain cannot re-stage pre-truncate bytes after the barrier. */
   dtfs_stage_cancel_range(inode, 0, LLONG_MAX);
   truncate_setsize(inode, 0);
   filemap_fdatawait_keep_errors(inode->i_mapping);
   dtfs_stage_cancel_range(inode, 0, LLONG_MAX);
   if (atomic_read(&DTFS_I(inode)->stage_inflight) > 0)
    (void)dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
   if (inode->i_mapping->nrpages)
    truncate_inode_pages(inode->i_mapping, 0);
   ret = 0;
  } else {
   ret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
   if (!ret)
    ret = filemap_write_and_wait(inode->i_mapping);
   if (!ret && attr->ia_size < old_size) {
    dtfs_stage_cancel_range(inode, attr->ia_size, old_size);
    truncate_setsize(inode, attr->ia_size);
    filemap_fdatawait_keep_errors(inode->i_mapping);
   }
  }
  if (!ret && sbi->has_data_channel)
   ret = dtfs_data_barrier(sbi, inode->i_ino, DTFS_BARRIER_TRUNCATE,
                           (u64)attr->ia_size);
  if (ret) {
   if (attr->ia_size < old_size)
    i_size_write(inode, old_size);
  } else {
   if (attr->ia_size > old_size)
    truncate_setsize(inode, attr->ia_size);
   /* B01 sparse-hole: keep the written-extent map exact.  A truncate to
    * zero makes the (empty) map authoritative: from now on every data
    * byte comes from this client, so SEEK can answer locally. */
   if (attr->ia_size == 0)
    dtfs_ext_reset(inode, true);
   else if (attr->ia_size < old_size)
    dtfs_ext_shrink(inode, attr->ia_size);
   /* Truncate is a content change: bumps the rcache generation before the
    * physical drop, so a fill that lands after the drop cannot hand
    * pre-truncate bytes to a fault enqueued from now on. */
   atomic64_inc(&DTFS_I(inode)->write_gen);
   dtfs_dedup_invalidate_inode(inode);
   if (attr->ia_valid & ATTR_MODE) {
    inode->i_mode = (inode->i_mode & S_IFMT) | (attr->ia_mode & 07777);
    jvalid |= 1;
    jwire.mode = cpu_to_be32(attr->ia_mode & 07777);
   }
   if (attr->ia_valid & ATTR_UID) {
    i_uid_write(inode, from_kuid(&init_user_ns, attr->ia_uid));
    jvalid |= 2;
    jwire.uid = cpu_to_be32(from_kuid(&init_user_ns, attr->ia_uid));
   }
   if (attr->ia_valid & ATTR_GID) {
    i_gid_write(inode, from_kgid(&init_user_ns, attr->ia_gid));
    jvalid |= 4;
    jwire.gid = cpu_to_be32(from_kgid(&init_user_ns, attr->ia_gid));
   }
   if (attr->ia_valid & ATTR_ATIME) {
    inode_set_atime_to_ts(inode, attr->ia_atime);
    jvalid |= 16;
    jwire.atime_ns = cpu_to_be64(timespec64_to_ns(&attr->ia_atime));
   }
   if (attr->ia_valid & ATTR_MTIME) {
    spin_lock(&DTFS_I(inode)->mtime_lock);
    inode_set_mtime_to_ts(inode, attr->ia_mtime);
    DTFS_I(inode)->mtime_gen++;
    DTFS_I(inode)->mtime_dirty = false;
    spin_unlock(&DTFS_I(inode)->mtime_lock);
    jvalid |= 32;
    jwire.mtime_ns = cpu_to_be64(timespec64_to_ns(&attr->ia_mtime));
   }
   inode_set_ctime_to_ts(inode, current_time(inode));
   jvalid |= 8;
   jwire.size = cpu_to_be64(attr->ia_size);
   jwire.valid = cpu_to_be32(jvalid);
   put_unaligned_be64(inode->i_ino, jb);
   memcpy(jb + 8, &jwire, sizeof(jwire));
   put_unaligned_be32(0, jb + 8 + sizeof(jwire));
   jret = dtfs_journal_append(sbi, DTFS_J_SETATTR, jb, sizeof(jb), &jseq);
  if (jret) {
   ret = jret;
   if (attr->ia_size < old_size)
    i_size_write(inode, old_size);
  } else {
    WRITE_ONCE(DTFS_I(inode)->attr_seq, jseq);
    dtfs_journal_note_setattr(sbi, jseq);
    if (jseq > READ_ONCE(DTFS_I(inode)->create_seq))
     /* Order against writeback: a WRITE frame for this inode must not
      * reach the server before the truncate, or the applied shrink would
      * erase data already flushed by the new writes. */
     WRITE_ONCE(DTFS_I(inode)->create_seq, jseq);
    /* K-P0-5: flush the truncate journal record BEFORE releasing
     * invalidate_lock and propagate any error instead of ignoring it. */
    if (sbi->has_data_channel)
     ret = dtfs_journal_sync(sbi);
   }
  }
  up_write(&inode->i_mapping->invalidate_lock);
  if (!ret)
   atomic64_inc(&sbi->ev_setattr_local);
  return ret;
 }
 if (attr->ia_valid & ATTR_SIZE) {
  ret = inode_newsize_ok(inode, attr->ia_size);
  if (ret)
   return ret;
  /* Captured before i_size_write below: both the staging-range cancel and
   * the written-extent shrink need the pre-truncate size (the old code
   * read i_size after overwriting it and cancelled nothing). */
  size_before = i_size_read(inode);
  valid |= 8;
  wire.size = cpu_to_be64(attr->ia_size);
 }
 if (attr->ia_valid & ATTR_MODE) { valid |= 1; wire.mode = cpu_to_be32(attr->ia_mode & 07777); }
 if (attr->ia_valid & ATTR_UID) { valid |= 2; wire.uid = cpu_to_be32(from_kuid(&init_user_ns, attr->ia_uid)); }
 if (attr->ia_valid & ATTR_GID) { valid |= 4; wire.gid = cpu_to_be32(from_kgid(&init_user_ns, attr->ia_gid)); }
 if (attr->ia_valid & ATTR_ATIME) { valid |= 16; wire.atime_ns = cpu_to_be64(timespec64_to_ns(&attr->ia_atime)); }
 if (attr->ia_valid & ATTR_MTIME) { valid |= 32; wire.mtime_ns = cpu_to_be64(timespec64_to_ns(&attr->ia_mtime)); }
 wire.valid = cpu_to_be32(valid);
 if((valid&8) && (attr->ia_valid&ATTR_OPEN))rpc_flags|=2;
 down_write(&inode->i_mapping->invalidate_lock);
 if ((valid & 8) && attr->ia_size == 0) {
  if (DTFS_SB(inode->i_sb)->has_data_channel) {
   /* K-P0-5: cancel local staging and discard dirty pages BEFORE sending
    * DTFS_BARRIER_TRUNCATE(0) and DTFS_SETATTR so concurrent writeback cannot
    * resurrect pre-truncate data. */
   dtfs_stage_cancel_range(inode, 0, LLONG_MAX);
   truncate_setsize(inode, 0);
   filemap_fdatawait_keep_errors(inode->i_mapping);
   dtfs_stage_cancel_range(inode, 0, LLONG_MAX);
   if (atomic_read(&DTFS_I(inode)->stage_inflight) > 0)
    (void)dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
   if (inode->i_mapping->nrpages)
    truncate_inode_pages(inode->i_mapping, 0);
   ret = 0;
  } else {
   /* Without split data channel, wait out any in-flight writeback and let the
    * server authorize DTFS_SETATTR BEFORE discarding local pages/size so an
    * error (EACCES/EROFS/ESTALE) never wipes local file contents. */
   ret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
   if (!ret)
    ret = filemap_write_and_wait(inode->i_mapping);
  }
 } else {
  ret = dtfs_stage_sync_inode(inode, 0, LLONG_MAX, 0);
  if (!ret)
   ret = filemap_write_and_wait(inode->i_mapping);
  if (!ret && (valid & 8) && attr->ia_size < size_before &&
      DTFS_SB(inode->i_sb)->has_data_channel) {
   dtfs_stage_cancel_range(inode, attr->ia_size, size_before);
   truncate_setsize(inode, attr->ia_size);
   filemap_fdatawait_keep_errors(inode->i_mapping);
  }
 }
 if (!ret && (valid & 8) && DTFS_SB(inode->i_sb)->has_data_channel)
  ret = dtfs_data_barrier(DTFS_SB(inode->i_sb), inode->i_ino,
                          DTFS_BARRIER_TRUNCATE, (u64)attr->ia_size);
 if (!ret && (attr->ia_valid & ATTR_MTIME)) {
  spin_lock(&DTFS_I(inode)->mtime_lock);
  DTFS_I(inode)->mtime_gen++;
  DTFS_I(inode)->mtime_dirty = false;
  spin_unlock(&DTFS_I(inode)->mtime_lock);
 }
 mutex_lock(&DTFS_I(inode)->wb_lock);
 if (!ret) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_setattr_rpc);
  ret = dtfs_rpc(inode->i_sb, DTFS_SETATTR, inode->i_ino, df ? df->fh : 0,
                 0, 0, rpc_flags, &wire, sizeof(wire), &stat, sizeof(stat), &len);
 }
 if (!ret && len != sizeof(stat))
  ret = -EPROTO;
 if(!ret && (valid&8))i_size_write(inode,attr->ia_size);
 mutex_unlock(&DTFS_I(inode)->wb_lock);
 if (ret) {
  if ((valid & 8) && attr->ia_size < size_before)
   i_size_write(inode, size_before);
 } else {
  if (valid & 8) {
   if (attr->ia_size < size_before && !DTFS_SB(inode->i_sb)->has_data_channel) {
    dtfs_stage_cancel_range(inode, attr->ia_size, LLONG_MAX);
    truncate_setsize(inode, attr->ia_size);
    filemap_fdatawait_keep_errors(inode->i_mapping);
   } else if (attr->ia_size > size_before) {
    truncate_setsize(inode, attr->ia_size);
   }
   /* B01 sparse-hole: mirror the truncate in the written-extent map (see
    * the local-meta path above). */
   if (attr->ia_size == 0)
    dtfs_ext_reset(inode, true);
   else if (attr->ia_size < size_before)
    dtfs_ext_shrink(inode, attr->ia_size);
   /* Truncate is a content change: bump before the physical drop (see the
    * local-meta path above). */
   dtfs_bump_write_gen(inode);
   dtfs_dedup_invalidate_inode(inode);
  }
  ret = dtfs_apply_stat(inode, &stat);
 }
 up_write(&inode->i_mapping->invalidate_lock);
 return ret;
}

/* Reclaim only clean, unlocked pages of this mount; never discard dirty data.
 * The rotating inode cursor bounds each fault's scan and avoids an unbounded LRU.
 * Cost per inode is bounded to one 4 MiB window at a rotating offset: with
 * sixteen 128 MiB files being rewritten, the old "tail window, else walk the
 * whole mapping" fallback walked 32k pages per inode per admission and turned
 * budget pressure into a page-lock storm.  The window offset advances on every
 * call, so successive admissions sweep the mapping and still find the clean
 * pages a sustained rewrite leaves behind. */
#define DTFS_RECLAIM_WINDOW 1024U
static unsigned long dtfs_reclaim_inode(struct inode *inode, unsigned int window)
{
 struct address_space *mapping = inode->i_mapping;
 pgoff_t pages = (i_size_read(inode) + PAGE_SIZE - 1) >> PAGE_SHIFT;
 pgoff_t span, start, last, wrap;
 unsigned long freed;
 if (S_ISDIR(inode->i_mode) || !pages)
  return READ_ONCE(mapping->nrpages) ?
         invalidate_mapping_pages(mapping, 0, -1) : 0;
 span = min_t(pgoff_t, pages, DTFS_RECLAIM_WINDOW);
 start = (pgoff_t)window * DTFS_RECLAIM_WINDOW % pages;
 last = min_t(pgoff_t, start + span, pages) - 1;
 freed = invalidate_mapping_pages(mapping, start, last);
 if (!freed && start && start + span > pages) {
  /* Only a window that runs past EOF wraps: exactly reaching EOF must not
   * fall through to a whole-mapping scan (start + span == pages gives a
   * wrap of 0, and index -1 would mean "to the end"). */
  wrap = start + span - pages;
  freed = invalidate_mapping_pages(mapping, 0, wrap - 1);
 }
 return freed;
}
/* Returns the number of pages freed, or -1 when another task holds the
 * reclaim mutex (used by the page-budget wait loop as a progress signal).
 * force: the bounded-fallback path (drain STALLED, O_DIRECT admission) gets a
 * full eight-window sweep, still with mutex_trylock -- eviction never waits
 * and never runs under a page lock.
 * It only reclaims clean pages; dirty data still goes through writeback. */
static long dtfs_reclaim_clean(struct super_block *sb, bool force)
{
 struct dtfs_sb *sbi=DTFS_SB(sb);
 struct inode *inode, *batch[64];
 unsigned int count=0, i, window, passes=1, k, pass_scan;
 u64 pcap = sbi->page_cache_bytes ? sbi->page_cache_bytes : sbi->cache_bytes;
 s64 used = sbi->budget ? atomic64_read(&sbi->budget->used) : 0;
 s64 dirty = sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0;
 bool near_cap = used > (s64)(sbi->pool_reserve_total + pcap - (pcap >> 3));
 unsigned long idx, last_idx = 0;
 bool wrapped = false;
 long freed=0;
 if(!mutex_trylock(&sbi->reclaim_lock))return -1;
 if (force) {
  passes = 8;
  atomic64_inc(&dtfs_pool.reclaim_forced);
 }
 else if (near_cap)
  passes = 8;
 window = (unsigned int)atomic_inc_return(&sbi->reclaim_window);
 /* v0.3: O(batch) cursor walk over mount-private live_inodes xarray under RCU
  * (eliminates O(N^2/64) s_inode_list_lock spinlock soft-lockups at 50M files). */
 idx = sbi->reclaim_cursor;
 rcu_read_lock();
 for (pass_scan = 0; pass_scan < 2 && count < ARRAY_SIZE(batch); pass_scan++) {
  unsigned int scanned = 0;
  bool hit_end = true;

  xa_for_each_start(&sbi->live_inodes, idx, inode, idx) {
   if (++scanned > 4096U) {
    last_idx = idx + 1;
    hit_end = false;
    break;
   }
   if (!S_ISREG(inode->i_mode) && !S_ISDIR(inode->i_mode))
    continue;
   if (!READ_ONCE(inode->i_mapping->nrpages))
    continue;
   if (READ_ONCE(inode->i_state) & (I_FREEING | I_WILL_FREE | I_NEW))
    continue;
   if (!igrab(inode))
    continue;
   batch[count++] = inode;
   if (count == ARRAY_SIZE(batch)) {
    last_idx = idx + 1;
    hit_end = false;
    break;
   }
  }
  if (!hit_end)
   break;
  if (idx == 0 && !sbi->reclaim_cursor)
   break;
  idx = 0;
  wrapped = true;
 }
 rcu_read_unlock();
 sbi->reclaim_cursor = (count == ARRAY_SIZE(batch) || !wrapped) ? last_idx : 0;
 for(i=0;i<count;i++){
  for (k = 0; k < passes; k++)
   freed += (long)dtfs_reclaim_inode(batch[i], window + k);
  if ((i & 63U) == 63U)
   cond_resched();
 }
 if (!freed && near_cap && used > dirty + (s64)(8ULL << 20)) {
  for (i = 0; i < count && freed < 256; i++) {
   for (k = passes; k < 32 && freed < 256; k++)
    freed += (long)dtfs_reclaim_inode(batch[i], window + k);
  }
 }
 for(i=0;i<count;i++)
  iput(batch[i]);
 mutex_unlock(&sbi->reclaim_lock);
 if (freed > 0)
  atomic64_add(freed, &sbi->ev_reclaim_freed);
 return freed;
}
/* Page cache accounting lives with PagePrivate and is returned on every eviction.
 *
 * Lock/wait order (there is no cycle):
 *   inode rwsem (VFS) -> page lock (grab/copy) -> RELEASE -> budget wait
 *   wb_lock -> slot mutex -> RPC            (never taken under a page lock)
 *   reclaim_lock: mutex_trylock only (skipped, never waited on)
 *   dirty_lock / close_lock / read_lock: spinlocks, never held across sleeps
 *   budget charges: lock-free cmpxchg; budget waits: interruptible sleep on
 *   the pool waitqueue (progress-woken, never entered with a page lock held)
 * No path ever waits for the budget, a slot, an RPC or reclaim while holding
 * a page lock, so writeback (which needs page locks) and admission (which
 * waits for budget that eviction returns) cannot form a cycle: every wait
 * edge points away from the page lock.
 */
/* Wait-first admission for metadata charges (open-file structs, inodes, ACL,
 * symlink and xattr buffers).  Budget pressure is waited out, never turned
 * into ENOMEM (C11): the charge reclaims and sleeps interruptibly until
 * pressure_wait_ms (default 120 s), and every budget release wakes it early.
 * After the deadline an open-file/ACL/symlink charge (errno channel) is
 * force-admitted with a soft overcommit (R9) while an inode charge is bounded
 * by meta_admit_ms and then fails -EBUSY (alloc_inode NULL); D2/T4, the wait
 * itself stays interruptible so the whole traversal is killable. */
/* B14 (window 6): the mount's metadata budget charges every live inode and
 * only gives it back when the VFS evicts the inode.  A create-heavy
 * workload (a million-entry directory) fills the budget with unreferenced
 * but cached inodes while the host has plenty of free RAM, so the kernel's
 * own dentry/inode shrinkers never run; the inode charge then waits out
 * meta_admit_ms and alloc_inode returns NULL, surfacing ENOMEM from
 * create(2) at ~120k entries (real node: budget used ~= cap, dirty_inodes
 * 0, nothing evictable by the page path).  Under that pressure the mount
 * must prune its own VFS caches: drop unused dentries (releasing their
 * inode references) and evict the clean, unreferenced inodes.  This is
 * safe by construction: the dirty list owns an inode reference per dirty
 * inode, staged entries hold their inode, and open files/dentries pin
 * theirs, so nothing with pending bytes is ever evicted here. */
#define DTFS_META_EVICT_MS 250U
static bool dtfs_meta_evict(struct dtfs_sb *sbi)
{
 unsigned long now = jiffies;
 u64 pool_floor = dtfs_pool_meta_floor() + (4ULL << 20);
 bool local_high, pool_tight;

 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return false;
 if (time_before(now, READ_ONCE(sbi->meta_evict_at)))
  return false;
 local_high = atomic64_read(&sbi->budget->used) >
              sbi->cache_bytes - sbi->cache_bytes / 16;
 pool_tight = dtfs_pool_available() <= pool_floor &&
              atomic64_read(&sbi->budget->inodes_live) > 1;
 if (!local_high && !pool_tight)
  return false;
 WRITE_ONCE(sbi->meta_evict_at,
            now + msecs_to_jiffies(DTFS_META_EVICT_MS));
 atomic64_inc(&sbi->ev_meta_evictions);
 /* Review F4: shrink_dcache_sb() walks the sb dentry LRU and frees every
  * unused dentry WITHOUT consulting dtfs_dentry_delete()'s retain policy
  * -- including idle directory dentries, whose eviction then drops the
  * client's directory snapshot (dir_entries/dir_hash) and costs an
  * O(entries) READDIR rebuild on the next touch (the "9k-entry directory
  * degraded creates to ~5/s" shape).  Sweep inodes first; run the dcache
  * sweep only when that freed nothing (the budget pinned by
  * dentry-referenced inodes) or when the dentry-grace window has passed,
  * so sustained pressure cannot thrash snapshots every 250 ms. */
 {
  /* K1 (stability review 2): decide on CURRENT pressure, never on a
   * budget delta.  Inode charges are returned asynchronously in the RCU
   * free_inode callback while page charges return synchronously during
   * the sweep, so a delta misstates progress in BOTH directions: an
   * inode sweep that freed page charges would skip the mandatory dcache
   * sweep for up to the dentry grace while dentry-pinned inodes still
   * hold the budget (the B14 ENOMEM wedge), and a page-less inode sweep
   * looks like no progress and thrashes directory snapshots.  While the
   * 15/16 watermark (or shared node-pool floor) still holds after the
   * inode sweep, the dcache sweep is mandatory for progress. */
  /* v0.3: run targeted clean-unopened LRU pruning first (avoids stop-the-world
   * shrink_dcache_sb() directory snapshot thrashing); only fall back to
   * evict_inodes / shrink_dcache_sb if the 15/16 watermark still holds. */
  (void)dtfs_meta_trim_targeted(sbi, 512U, true);
  evict_inodes(sbi->sb);
  if (atomic64_read(&sbi->budget->used) >
      sbi->cache_bytes - sbi->cache_bytes / 16 ||
      (dtfs_pool_available() <= pool_floor &&
       atomic64_read(&sbi->budget->inodes_live) > 1)) {
   shrink_dcache_sb(sbi->sb);
   WRITE_ONCE(sbi->meta_dcache_at,
              jiffies + msecs_to_jiffies(clamp_t(uint,
               READ_ONCE(dtfs_dentry_grace_ms), 1000U, 600000U)));
   /* The dentry drop releases inode references; sweep them now. */
   evict_inodes(sbi->sb);
  }
 }
 /* An eviction makes room for the charge that is waiting right now; the
  * starvation latch from an earlier bounded give-up must not short-circuit
  * it. */
 WRITE_ONCE(dtfs_meta_starve_until, 0);
 return true;
}

static int dtfs_charge_admit(struct dtfs_sb *sbi, u64 amount, bool inode_charge)
{
 unsigned long deadline = dtfs_pressure_deadline();
 /* D2: inode charges take the shorter, bound-or-fail path below. */
 unsigned int meta_ms = READ_ONCE(dtfs_meta_admit_ms);
 bool meta_bounded = inode_charge && meta_ms > 0;
 unsigned long op_start = jiffies;
 unsigned int sleep_ms = DTFS_BUDGET_SLEEP_MIN_MS;
 bool waited = false;
 bool evict_extended = false;
 int ret;

 if (meta_bounded)
  deadline = jiffies + msecs_to_jiffies(clamp_t(unsigned int, meta_ms,
                                                100U, 30000U));
 for (;;) {
  ret = dtfs_reserve(sbi, amount);
  if (!ret) {
   if (meta_bounded)
    WRITE_ONCE(dtfs_meta_starve_until, 0);
   break;
  }
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  if (inode_charge) {
   /* B14: release charges held by clean, unreferenced inodes before this
    * charge can fail -- a mount with hundreds of thousands of cached-but-
    * unused inodes must evict, not refuse.  A huge directory makes one
    * eviction sweep slower than the bounded meta deadline, so the charge
    * gets one extended deadline after the sweep ran. */
   if (dtfs_meta_evict(sbi) && !evict_extended) {
    evict_extended = true;
    if (meta_bounded)
     deadline = jiffies + msecs_to_jiffies(clamp_t(unsigned int,
          READ_ONCE(dtfs_meta_admit_ms), 100U, 30000U));
   }
  }
  if (amount > sbi->cache_bytes || amount > READ_ONCE(dtfs_pool.cap)) {
   /* A charge neither bound could ever hold: no amount of waiting or
    * eviction admits it. */
   dtfs_pressure_report(sbi, DTFS_PRESSURE_META,
                        jiffies_to_msecs(jiffies - op_start), amount);
   if (!inode_charge || meta_bounded) {
    atomic64_inc(&sbi->ev_reserve_busy);
    if (waited)
     dtfs_pressure_note_wait(sbi, op_start);
    return -EBUSY;
   }
   dtfs_charge_force(sbi, amount);
   break;
  }
  if (time_after_eq(jiffies, deadline)) {
   /* R9 (user directive 2026-11-12): capacity pressure must not surface
    * as short-time errors -- metadata charges with an errno channel
    * (open-file structs, ACL, symlink/xattr buffers) are admitted with a
    * soft overcommit the background eviction pays back instead of
    * failing an open/read that only lacked a few KiB.  Inode charges
    * have no errno channel and are the traversal hot spot: D2/T4 bounds
    * them (meta_admit_ms) and fails them with -EBUSY instead of
    * crawling one inode per pressure deadline. */
   dtfs_pressure_report(sbi, DTFS_PRESSURE_META,
                        jiffies_to_msecs(jiffies - op_start), amount);
   if (waited)
    dtfs_pressure_note_wait(sbi, op_start);
   if (meta_bounded) {
    /* D2/T4: an inode charge never force-charges.  Give up with a
     * retryable -EBUSY (alloc_inode NULL) after the bounded wait and
     * latch the starvation so later inode charges fail fast. */
    WRITE_ONCE(dtfs_meta_starve_until, jiffies + HZ);
    atomic64_inc(&sbi->ev_meta_admit_bounded);
    return -EBUSY;
   }
   dtfs_charge_force(sbi, amount);
   break;
  }
  if (meta_bounded &&
      time_before(jiffies, READ_ONCE(dtfs_meta_starve_until))) {
   /* Starvation latched by an earlier charge: fail fast instead of
    * waiting out another full meta deadline (D2/T4). */
   atomic64_inc(&sbi->ev_meta_admit_bounded);
   return -EBUSY;
  }
  waited = true;
  dtfs_pressure_maybe_report(sbi, DTFS_PRESSURE_META, op_start, amount);
  ret = dtfs_budget_wait(sbi, deadline, &sleep_ms);
  if (ret) {
   if (ret != -EBUSY) { /* signal or unmount */
    if (waited)
     dtfs_pressure_note_wait(sbi, op_start);
    return ret;
   }
   dtfs_pressure_report(sbi, DTFS_PRESSURE_META,
                        jiffies_to_msecs(jiffies - op_start), amount);
   if (waited)
    dtfs_pressure_note_wait(sbi, op_start);
   if (meta_bounded) {
    /* D2/T4: the sleep hit the bound first; same give-up as the
     * deadline branch above -- never force-charge an inode. */
    WRITE_ONCE(dtfs_meta_starve_until, jiffies + HZ);
    atomic64_inc(&sbi->ev_meta_admit_bounded);
    return -EBUSY;
   }
   /* R9: see the deadline branch above — admit metadata charges with an
    * errno channel via soft overcommit instead of returning -EBUSY. */
   dtfs_charge_force(sbi, amount);
   break;
  }
 }
 if (waited)
  dtfs_pressure_note_wait(sbi, op_start);
 return 0;
}
/* Liveness: admission is charged per page without blocking; callers release
 * the page lock and retry through dtfs_budget_wait() until the long pressure
 * deadline (pressure_wait_ms, default 120 s), with -EBUSY only as the final
 * backstop.
 */
/* Returns 1 when this call charged the page, 0 when it was already charged
 * (the charge belongs to an earlier caller), and -EAGAIN when the budget is
 * exhausted.  Callers that later release their charges must not drop one they
 * do not own.  Buffered/read pages keep both floors free (metadata F plus
 * the O_DIRECT reserve G); direct page charges only keep F (they may consume
 * G, which is exactly what G is held for). */
static int dtfs_page_try_reserve_floor(struct page *page, u64 floor)
{
 struct dtfs_sb *sbi = DTFS_SB(page->mapping->host->i_sb);
 int ret;
 if (PagePrivate(page))
  return 0;
 ret = dtfs_reserve_floor(sbi, PAGE_SIZE, floor);
 if (ret)
  return -EAGAIN;
 refcount_inc(&sbi->budget->refs);
 attach_page_private(page, sbi->budget);
 return 1;
}
static int dtfs_page_try_reserve(struct page *page)
{
 return dtfs_page_try_reserve_floor(page,
                                    dtfs_pool_meta_floor() + dtfs_direct_floor());
}
/* One backoff round for a full budget.  The caller must hold no page lock
 * (it drops the page first).  Reclaims, kicks the dirty worker and sleeps
 * interruptibly 5..25 ms on the pool waitqueue: any budget release wakes it
 * to retry at once, the timeout only bounds an idle round.  -EBUSY is
 * returned only once the caller's long pressure deadline has passed. */
/* Kick one sharded writeback stream immediately (round-robin over workers). */
static void dtfs_dirty_kick(struct dtfs_sb *sbi, unsigned long delay)
{
 unsigned int index;
 if (!sbi->dirty_workers_initialized || READ_ONCE(sbi->dirty_dispatch_stop))
  return;
 index = (unsigned int)atomic_inc_return(&sbi->dirty_cursor) % dtfs_dirty_worker_count();
 mod_delayed_work(system_unbound_wq, &sbi->dirty_workers[index].work, delay);
}
/* Kick every shard: the STALLED path needs the whole drain working, not one
 * round-robin shard per 25 ms. */
static void dtfs_dirty_kick_all(struct dtfs_sb *sbi)
{
 unsigned int i;
 if (!sbi->dirty_workers_initialized || READ_ONCE(sbi->dirty_dispatch_stop))
  return;
 for (i = 0; i < dtfs_dirty_worker_count(); i++)
  mod_delayed_work(system_unbound_wq, &sbi->dirty_workers[i].work, 0);
}
/* Arm a worker without postponing one that is already pending. */
static void dtfs_dirty_arm(struct dtfs_sb *sbi, unsigned long delay)
{
 unsigned int index;
 if (!sbi->dirty_workers_initialized || READ_ONCE(sbi->dirty_dispatch_stop))
  return;
 index = (unsigned int)atomic_inc_return(&sbi->dirty_cursor) % dtfs_dirty_worker_count();
 queue_delayed_work(system_unbound_wq, &sbi->dirty_workers[index].work, delay);
}

static int dtfs_budget_wait(struct dtfs_sb *sbi, unsigned long deadline,
                            unsigned int *sleep_ms)
{
 s64 seq;
 long reclaimed;

 if (READ_ONCE(sbi->stopping))
  return -ESHUTDOWN;
 if (signal_pending(current))
  return -ERESTARTSYS;
 if (time_after_eq(jiffies, deadline)) {
  atomic64_inc(&sbi->ev_reserve_busy);
  return -EBUSY;
 }
 atomic64_inc(&sbi->ev_reserve_wait);
 seq = atomic64_read(&dtfs_pool.budget_wake_seq);
 /* Reclaim runs synchronously here; if it just returned budget, retry the
  * reservation immediately.  Sleeping first would add a fixed 5-25 ms to a
  * write(2) that only lacked a clean page, which is exactly the tail this
  * path must not create. */
 reclaimed = dtfs_reclaim_clean(sbi->sb, false);
 if (reclaimed > 0) {
  *sleep_ms = DTFS_BUDGET_SLEEP_MIN_MS;
  return 0;
 }
 if (reclaimed < 0) {
  /* Another thread is actively reclaiming clean pages for this mount right
   * now: wake as soon as it releases budget instead of escalating sleep_ms. */
  wait_event_interruptible_timeout(
   dtfs_pool.budget_wait,
   READ_ONCE(sbi->stopping) ||
   atomic64_read(&dtfs_pool.budget_wake_seq) != seq,
   max_t(unsigned long, 1UL, msecs_to_jiffies(1)));
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  return 0;
 }
 dtfs_dirty_kick_all(sbi);
 if (sbi->pool_watch_initialized && !READ_ONCE(sbi->stopping) &&
     sbi->budget &&
     atomic64_read(&sbi->budget->used) >
     (s64)(sbi->cache_bytes - sbi->cache_bytes / 16))
  mod_delayed_work(system_unbound_wq, &sbi->pool_watch_work, 0);
 /* W4 multi-mount fairness: if another mount holds dirty pages or clean cache
  * that pins the shared pool, wake its writeback/pool-watch workers so a
  * sibling mount cannot starve behind an idle cache on another mount. */
 if ((atomic64_read(&dtfs_pool.dirty_bytes) > 0 ||
      dtfs_pool_available() <= dtfs_pool_meta_floor() + dtfs_direct_floor() +
                               (8ULL << 20)) &&
     mutex_trylock(&dtfs_pool.lock)) {
  struct dtfs_sb *peer;

  list_for_each_entry(peer, &dtfs_pool.mounts, pool_node) {
   if (peer != sbi && !READ_ONCE(peer->stopping) && peer->budget) {
    if (atomic64_read(&peer->budget->dirty_bytes) > 0)
     dtfs_dirty_kick_all(peer);
    if (peer->pool_watch_initialized &&
        atomic64_read(&peer->budget->used) >
        (s64)peer->pool_reserve_total + (16LL << 20))
     mod_delayed_work(system_unbound_wq, &peer->pool_watch_work, 0);
   }
  }
  mutex_unlock(&dtfs_pool.lock);
 }
 dtfs_stage_wake(sbi);
 wait_event_interruptible_timeout(
  dtfs_pool.budget_wait,
  READ_ONCE(sbi->stopping) ||
  atomic64_read(&dtfs_pool.budget_wake_seq) != seq,
  msecs_to_jiffies(*sleep_ms));
 if (atomic64_read(&dtfs_pool.budget_wake_seq) != seq)
  *sleep_ms = DTFS_BUDGET_SLEEP_MIN_MS;
 else
  *sleep_ms = min(*sleep_ms * 2, (unsigned int)DTFS_BUDGET_SLEEP_MAX_MS);
 if (READ_ONCE(sbi->stopping))
  return -ESHUTDOWN;
 if (signal_pending(current))
  return -ERESTARTSYS;
 return 0;
}
/* Detach the page's budget exactly once.  attach_page_private() takes a page
 * reference and detach_page_private() releases it, so this must pair that
 * put exactly once too; a raced loser must neither put the page again nor
 * drop the budget reference twice (both would corrupt refcounts and free
 * live objects).  Readahead may release its page lock before an error path
 * runs, so reclaim can race this detach.  (Reserve always runs under the
 * page lock, so attach cannot race a detach.) */
static void dtfs_page_unreserve(struct page *page)
{
 struct dtfs_budget *budget = (struct dtfs_budget *)page_private(page);
 if (!budget || !PagePrivate(page))
  return;
 if (cmpxchg(&page->private, (unsigned long)budget, 0) !=
     (unsigned long)budget)
  return;
 ClearPagePrivate(page);
 put_page(page);
 atomic64_sub(PAGE_SIZE, &budget->used);
 dtfs_pool_release(PAGE_SIZE);
 dtfs_budget_put(budget);
}
static int dtfs_releasepage(struct page *page, gfp_t mask)
{
 if (PageDirty(page) || PageWriteback(page))
  return 0;
 dtfs_page_unreserve(page);
 return 1;
}
static void dtfs_invalidatepage(struct page *page, unsigned int offset, unsigned int length)
{
 if (offset == 0 && length == PAGE_SIZE) {
  struct dtfs_budget *budget = PagePrivate(page) ?
                               (struct dtfs_budget *)page_private(page) : NULL;
  if (PageDirty(page))
   dtfs_budget_dirty_sub(budget, PAGE_SIZE);
  dtfs_page_unreserve(page);
 }
}
static void dtfs_freepage(struct page *page)
{
 struct dtfs_budget *budget = PagePrivate(page) ?
                              (struct dtfs_budget *)page_private(page) : NULL;
 if (PageDirty(page))
  dtfs_budget_dirty_sub(budget, PAGE_SIZE);
 dtfs_page_unreserve(page);
}
static void dtfs_read_req_put(struct dtfs_read_req *req)
{
 if (refcount_dec_and_test(&req->refs))
  kfree(req);
}
static void dtfs_read_finish(struct dtfs_read_req *req, int result, unsigned int length)
{
 /* D5: the frame (and its fh reference) retires before any deferred CLOSE
  * for this fh may be delivered. */
 if (req->fh && req->sbi)
  dtfs_fh_track_dec(req->sbi, req->fh);
 if (req->sbi) {
  atomic_dec(&req->sbi->read_inflight);
  wake_up_all(&req->sbi->read_progress);
 }
 req->result = result;
 req->length = length;
 /* An abandoned waiter has already returned; never signal its completion
  * (and never let the worker touch the page: the waiter's page lock is gone). */
 if (!READ_ONCE(req->abandoned))
  complete(&req->done);
 if (req->page)
  put_page(req->page);
 dtfs_read_req_put(req);
}
/* S1 (2026-11-16): the read completion wait used to be one uninterruptible
 * 2*DTFS_TIMEOUT sleep.  A faulting reader therefore stayed in D through
 * SIGTERM/SIGKILL, and a lazy unmount could not release the mount until that
 * task's full budget expired (the field event showed a ~42 s put_super lag
 * behind a killed, wedged reader).  Wait in short TASK_KILLABLE slices: a
 * completion, a fatal signal, or an in-flight unmount now ends the wait
 * within one slice, and every non-completion exit takes the existing
 * abandoned-request path (worker sees the flag, skips the store, drops its
 * reference).  The total budget is unchanged and a healthy read still
 * completes long before the first slice expires. */
#define DTFS_READ_WAIT_SLICE_MS 1000
static int dtfs_read_wait(struct dtfs_sb *sbi, struct dtfs_read_req *req)
{
 unsigned long deadline = jiffies + 2 * (unsigned long)DTFS_TIMEOUT;
 unsigned long req_deadline = READ_ONCE(req->deadline);

 /* A caller deadline (the digest lazy hash's digest_wait_ms) bounds this
  * wait tighter than the fault path's 2*DTFS_TIMEOUT budget: one
  * cache-miss page must not outlive the caller's promised bound. */
 if (req_deadline && time_before(req_deadline, deadline))
  deadline = req_deadline;

 for (;;) {
  unsigned long slice;
  long left;

  if (time_after_eq(jiffies, deadline))
   return -ETIMEDOUT;
  slice = min_t(unsigned long, msecs_to_jiffies(DTFS_READ_WAIT_SLICE_MS),
                deadline - jiffies);
  left = wait_for_completion_killable_timeout(
      &req->done, slice ? slice : 1);
  if (left > 0)
   return 0;
  if (left < 0)
   return -EINTR;
  if (READ_ONCE(sbi->stopping))
   return -ESHUTDOWN;
 }
}
/* Execute one read chunk: a plain READ for a single fault, READ_BATCH(31)
 * for a coalesced cohort (up to 32 records / 1 MiB).  Per-item errnos are
 * stored on the request; a frame-level failure is returned for all. */
static void dtfs_read_store(struct dtfs_read_req *req, const void *data, size_t length)
{
 void *address;
 /* A server reply shorter than the request inside the file's i_size means
  * the server copy lags the client's dirty data: the tail of this page is
  * zero-filled below and the page is marked uptodate, hiding the shortfall
  * from every later reader.  Count and log it (diagnosis for the residual
  * E0463/0-byte class). */
 if (length < req->size && req->page) {
  struct address_space *mapping = req->page->mapping;
  struct inode *inode = mapping ? mapping->host : NULL;
  if (inode && req->offset + length < i_size_read(inode)) {
   struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
   struct dtfs_inode *di = DTFS_I(inode);
   bool lagging = di->dirty_listed ||
    mapping_tagged(mapping, PAGECACHE_TAG_DIRTY) ||
    mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK) ||
    dtfs_stage_inode_active(inode);
   atomic64_inc(&sbi->ev_read_short_in_size);
   pr_warn_ratelimited("dtfs: SHORT READ comm=%s pid=%d ino=%lu off=%llu len=%zu size=%u i_size=%lld nlink=%u icount=%d listed=%d dirty=%d wb=%d fh=%llu\n",
                       current->comm, current->pid, inode->i_ino,
                       (unsigned long long)req->offset, length, req->size,
                       (long long)i_size_read(inode), inode->i_nlink,
                       atomic_read(&inode->i_count), di->dirty_listed,
                       mapping_tagged(mapping, PAGECACHE_TAG_DIRTY) ? 1 : 0,
                       mapping_tagged(mapping, PAGECACHE_TAG_WRITEBACK) ? 1 : 0,
                       (unsigned long long)req->fh);
   if (lagging) {
    /* Never cache fabricated NUL bytes as PageUptodate while writeback or
     * staging is still catching up; leave !PageUptodate and retry cleanly. */
    req->length = 0;
    req->result = -EAGAIN;
    return;
   }
  }
 }
 if (req->buffer) {
  memcpy(req->buffer, data, length);
  memset((char *)req->buffer + length, 0, PAGE_SIZE - length);
  req->length = length;
  return;
 }
 address = kmap(req->page);
 memcpy(address, data, length);
 memset((char *)address + length, 0, PAGE_SIZE - length);
 kunmap(req->page);
 req->length = length;
}
static void dtfs_read_rpc_account(struct dtfs_sb *sbi, bool batch, u64 ns)
{
 atomic64_t *total = batch ? &sbi->ev_readbatch_rpc_ns : &sbi->ev_read_rpc_ns;
 atomic64_t *most = batch ? &sbi->ev_readbatch_rpc_ns_max : &sbi->ev_read_rpc_ns_max;
 atomic64_t *cnt = batch ? &sbi->ev_readbatch_rpc_cnt : &sbi->ev_read_rpc_cnt;
 atomic64_add(ns, total);
 atomic64_inc(cnt);
 if (ns > atomic64_read(most))
  atomic64_set(most, ns);
}
/* Rank 10 (A10): census of READ frames concurrently on the wire.  The
 * whole-queue splice serialised a burst onto one worker; the splice cap
 * lets sibling workers carry frames in parallel, which this counter (and
 * its high-water mark) measures directly. */
static void dtfs_read_frame_enter(struct dtfs_sb *sbi)
{
 int cur = atomic_inc_return(&sbi->read_frames_inflight);
 int max = atomic_read(&sbi->read_frames_inflight_max);

 while (cur > max &&
        atomic_cmpxchg(&sbi->read_frames_inflight_max, max, cur) != max)
  max = atomic_read(&sbi->read_frames_inflight_max);
}
static void dtfs_read_frame_exit(struct dtfs_sb *sbi)
{
 atomic_dec(&sbi->read_frames_inflight);
}
/* B10 w16 (window 16): read-path liveness.  The read fault path and the
 * readahead window each carry their own transport budget, and a dead data
 * plane made every page pay that budget again: a 256 MiB cold read ground
 * page by page for 20+ minutes (D state, SIGKILL pending).  One successful
 * READ reply proves the plane is alive; a READ that burned the full transport
 * budget with no successful reply in that window proves it is dead.  Latch
 * the dead plane and fail cold reads fast with -EIO until a reply clears it.
 * The latch is deliberately keyed on -ETIMEDOUT (budget actually burned) and
 * on a DTFS_TIMEOUT window with no READ success: quick resets/refusals stay on
 * the ordinary reconnect path (B12 idleclose), and budget/staging pressure
 * never touches the wire, so neither can turn backpressure into EIO. */
static bool dtfs_read_plane_dead(struct dtfs_sb *sbi)
{
 return time_before(jiffies, READ_ONCE(sbi->read_dead_until));
}
static void dtfs_read_plane_ok(struct dtfs_sb *sbi)
{
 WRITE_ONCE(sbi->read_ok_at, jiffies);
 if (READ_ONCE(sbi->read_dead_until)) {
  WRITE_ONCE(sbi->read_dead_until, 0);
  WRITE_ONCE(sbi->read_dead_probe_at, 0);
 }
}
static bool dtfs_read_plane_maybe_recover(struct dtfs_sb *sbi)
{
 unsigned long now, next_probe;
 struct dtfs_slot *slot;
 size_t len = 0;
 int ret;

 if (!dtfs_read_plane_dead(sbi))
  return false;
 now = jiffies;
 next_probe = READ_ONCE(sbi->read_dead_probe_at);
 if (next_probe && time_before(now, next_probe))
  return true;
 WRITE_ONCE(sbi->read_dead_probe_at, now + msecs_to_jiffies(1000));
 slot = dtfs_begin_op_pool(sbi->sb, dtfs_data_pool(sbi), DTFS_HEARTBEAT,
                           now + msecs_to_jiffies(100));
 if (IS_ERR(slot))
  return dtfs_read_plane_dead(sbi);
 ret = dtfs_exchange(sbi, slot, DTFS_HEARTBEAT, 0, 0, 0, 0, 0, 0, &len);
 dtfs_slot_put(sbi, slot);
 if (!ret) {
  dtfs_read_plane_ok(sbi);
  return false;
 }
 return dtfs_read_plane_dead(sbi);
}
static void dtfs_read_plane_fault(struct dtfs_sb *sbi, int ret)
{
 unsigned int ms = READ_ONCE(dtfs_read_plane_dead_ms);

 if (ret != -ETIMEDOUT || !ms)
  return;
 if (time_before(jiffies, READ_ONCE(sbi->read_ok_at) + DTFS_TIMEOUT))
  return;   /* a READ succeeded inside the transport budget: still alive */
 if (dtfs_read_plane_dead(sbi))
  return;   /* already latched: one warning per dead window */
 ms = clamp_t(unsigned int, ms, DTFS_READ_PLANE_DEAD_MS_MIN,
              DTFS_READ_PLANE_DEAD_MS_MAX);
 WRITE_ONCE(sbi->read_dead_probe_at, jiffies + msecs_to_jiffies(500));
 WRITE_ONCE(sbi->read_dead_until, jiffies + msecs_to_jiffies(ms));
 atomic64_inc(&sbi->ev_read_plane_dead);
 pr_warn_ratelimited("dtfs: mount_id=%llu read plane dead: READ burned %ums with no reply; cold reads fail -EIO for %ums\n",
                     sbi->mount_id, jiffies_to_msecs(DTFS_TIMEOUT), ms);
}
/* Map a completed read's errno at the fault/window boundary.  Fast-failed
 * requests while the plane was already latched dead carry req->result = -EIO
 * from the wire gate; the triggering request that actually waited out its
 * transport budget keeps its retryable -ETIMEDOUT so single-probe callers
 * observe a retryable failure while burst scans fast-fail subsequent pages. */
static int dtfs_read_result_errno(struct dtfs_sb *sbi, int ret)
{
 (void)sbi;
 return ret;
}
static int dtfs_read_chunk(struct dtfs_sb *sbi, struct dtfs_read_req **reqs,
                           unsigned int count)
{
 struct dtfs_slot_pool *pool = dtfs_data_pool(sbi);
 bool stateless = dtfs_stateless_data(sbi);
 struct dtfs_slot *slot;
 unsigned long deadline;
 size_t total = 0, len = 0, at, pos;
 unsigned int i, attempt = 0;
 unsigned int max_attempts = max_t(unsigned int, 4U, pool->slots_count + 2U);
 int ret;
 for (i = 0; i < count; i++)
  total += reqs[i]->size;
 ret = dtfs_rate(sbi, false, total, &deadline, false);
 if (ret)
  return ret;
retry:
 slot = dtfs_begin_op_pool(sbi->sb, pool,
                           count == 1 ? DTFS_READ : DTFS_READ_BATCH, deadline);
 if (IS_ERR(slot)) {
  ret = PTR_ERR(slot);
  if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
      ++attempt < max_attempts && time_before(jiffies, deadline)) {
   atomic64_inc(&sbi->ev_reconnect_retries);
   goto retry;
  }
  dtfs_read_plane_fault(sbi, ret);
  return ret;
 }
 if (count == 1) {
  u64 begin = ktime_get_ns();
  dtfs_read_frame_enter(sbi);
  ret = dtfs_exchange(sbi, slot, DTFS_READ, reqs[0]->ino,
                      stateless ? 0 : reqs[0]->fh,
                      reqs[0]->offset, reqs[0]->size, 0, 0, &len);
  dtfs_read_frame_exit(sbi);
  dtfs_read_rpc_account(sbi, false, ktime_get_ns() - begin);
  if (!ret)
   dtfs_read_plane_ok(sbi);   /* a READ reply proves the plane is alive */
  if (!ret && len > reqs[0]->size)
   ret = -EPROTO;
  if (!ret && !READ_ONCE(reqs[0]->abandoned))
   dtfs_read_store(reqs[0], slot->buffer, len);
  dtfs_slot_put(sbi, slot);
  /* B12: a transport failure drops the socket in dtfs_exchange(); the
   * reacquired slot reconnects, and a READ frame is idempotent, so resend
   * it transparently instead of failing the fault with ECONNRESET. */
  if (ret && dtfs_transport_retryable(ret) && ++attempt < max_attempts &&
      time_before(jiffies, deadline)) {
   atomic64_inc(&sbi->ev_reconnect_retries);
   goto retry;
  }
  dtfs_read_plane_fault(sbi, ret);
  return ret;
 }
 atomic64_inc(&sbi->ev_cohort_batches);
 put_unaligned_be32(count, slot->buffer);
 at = DTFS_BATCH_HEADER_BYTES;
 for (i = 0; i < count; i++) {
  put_unaligned_be64(reqs[i]->ino, slot->buffer + at);
  put_unaligned_be64(stateless ? 0 : reqs[i]->fh, slot->buffer + at + 8);
  put_unaligned_be64(reqs[i]->offset, slot->buffer + at + 16);
  put_unaligned_be32(reqs[i]->size, slot->buffer + at + 24);
  at += DTFS_BATCH_ITEM_BYTES;
 }
 {
  u64 begin = ktime_get_ns();
  dtfs_read_frame_enter(sbi);
  ret = dtfs_exchange(sbi, slot, DTFS_READ_BATCH, 0, 0, 0, 0, 0, at, &len);
  dtfs_read_frame_exit(sbi);
  dtfs_read_rpc_account(sbi, true, ktime_get_ns() - begin);
 }
 if (!ret)
  dtfs_read_plane_ok(sbi);   /* a READ reply proves the plane is alive */
 if (!ret) {
  pos = 0;
  for (i = 0; i < count; i++) {
   u32 error, length;
   if (len - pos < DTFS_BATCH_REPLY_BYTES) {
    ret = -EPROTO;
    break;
   }
   error = get_unaligned_be32(slot->buffer + pos);
   length = get_unaligned_be32(slot->buffer + pos + 4);
   pos += DTFS_BATCH_REPLY_BYTES;
   if (error) {
    reqs[i]->result = -(int)error;
    continue;
   }
   if (length > reqs[i]->size || len - pos < length) {
    ret = -EPROTO;
    break;
   }
   if (!READ_ONCE(reqs[i]->abandoned))
    dtfs_read_store(reqs[i], slot->buffer + pos, length);
   pos += length;
  }
 }
 dtfs_slot_put(sbi, slot);
 if (ret && dtfs_transport_retryable(ret) && ++attempt < max_attempts &&
     time_before(jiffies, deadline)) {
  atomic64_inc(&sbi->ev_reconnect_retries);
  goto retry;
 }
 dtfs_read_plane_fault(sbi, ret);
 return ret;
}
/* Lease-expiry read-handle refresh (design:
 * reports/dtfs-dev-drive-20261118/lease-handle-refresh-design.md).
 *
 * A server mount-lease lapse closes EVERY handle of the mount while the W7
 * resurrect keeps the SAME claim epoch, so the only observable is a dead
 * handle on the next READ.  The per-inode read handle (di->read_fh) is the
 * repairable cache: a handle error repairs it once per inode and the
 * repaired handle is reused, instead of the old OPEN->READ->CLOSE per page
 * that degraded bulk read-back to ~0.2 MB/s.  All state is inode-owned,
 * guarded by wb_lock, and closed on eviction. */

/* Snapshot the inode's cached read handle.  A handle from an older claim
 * epoch must never go to the wire: after a server restart the same ino may
 * name a different file (H22/H27).  The stale handle is closed
 * asynchronously. */
static u64 dtfs_read_fh_get(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 u64 fh = READ_ONCE(di->read_fh);

 if (!fh)
  return 0;
 if (READ_ONCE(di->epoch) != READ_ONCE(sbi->claim_epoch)) {
  /* Review F3: this snapshot runs under the caller's page lock, so it
   * must not take wb_lock (documented order: wb_lock -> slot mutex ->
   * RPC, never under a page lock).  The lazy epoch discard is a single
   * 64-bit cmpxchg; a racing install re-checks the epoch itself before
   * storing, so a stale store cannot survive. */
  if (cmpxchg64(&di->read_fh, fh, 0) == fh) {
   WRITE_ONCE(di->read_fh_refs, 0);
   dtfs_queue_close(inode, fh);
  }
  return 0;
 }
 return fh;
}

/* Install @fh as the inode's cached read handle and return the handle the
 * caller must use.  A loser of the install race is closed asynchronously and
 * the winner's handle reused (single flight, O(read workers) extra OPENs at
 * most, never O(pages)). */
static u64 dtfs_read_fh_install(struct inode *inode, u64 fh)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 u64 use;

 mutex_lock(&di->wb_lock);
 /* K2 (stability review 2): the claim-epoch re-check must live where the
  * store happens -- an epoch move between OPEN's check and this store
  * must never cache (or hand back) a pre-move handle, or the caller puts
  * it on the wire and can fill pages with another generation's file
  * (H22/H27). */
 if (READ_ONCE(di->epoch) != READ_ONCE(sbi->claim_epoch)) {
  use = 0;
 } else if (!di->read_fh) {
  WRITE_ONCE(di->read_fh, fh);
  use = fh;
 } else {
  use = di->read_fh;
 }
 mutex_unlock(&di->wb_lock);
 if (use != fh)
  dtfs_queue_close(inode, fh);
 return use;
}

/* Drop @fh from the cache after a handle error (EBADF/ENOENT/ESTALE only --
 * capacity signals like EMFILE/EBUSY are not handle death).  A borrowed fd
 * that still names the dead handle keeps working: the read path prefers the
 * cache, and the next repair installs a fresh handle. */
static void dtfs_read_fh_discard(struct inode *inode, u64 fh)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 dead = 0;

 mutex_lock(&di->wb_lock);
 if (di->read_fh == fh) {
  di->read_fh = 0;
  di->read_fh_refs = 0;
  dead = fh;
 }
 mutex_unlock(&di->wb_lock);
 if (dead)
  dtfs_queue_close(inode, dead);
}

/* OPEN(ino, O_RDONLY) one fresh read handle and install it into the cache.
 * Returns the handle to use (0 with *err set on failure).  EMFILE/EBUSY are
 * capacity, not handle death: count them, arm the sb-wide writeback-style
 * backoff and keep the error retryable so callers come back after the
 * window instead of hammering OPEN once per page. */
/* Review F2: the cached per-inode read handle pins one server handle per
 * file on local-first mounts, and nothing released it under server handle
 * pressure (the server's handle budget is finite).  When an OPEN is
 * refused for handle capacity (EMFILE/EBUSY), release a bounded batch of
 * IDLE cached handles (refs==0, i.e. no open file or reader borrowing it)
 * and let the caller retry its OPEN once.  Runs under the inode-list
 * spinlock only to build an igrab'ed batch; the closes are queued outside
 * (dtfs_queue_close may allocate). */
#define DTFS_FH_PURGE_MAX 32U	/* keep the purge batch off the stack limit */
static unsigned int dtfs_read_fh_release_idle(struct dtfs_sb *sbi)
{
 struct {
  struct inode *inode;
  u64 fh;
 } batch[DTFS_FH_PURGE_MAX];
 unsigned int n = 0, i;
 struct inode *inode;

 spin_lock(&sbi->sb->s_inode_list_lock);
 {
  /* K5: bound the scan -- a 1M-inode mount must not walk the whole list
   * with IRQs off from a readahead path; the purge is best-effort. */
  unsigned int scanned = 0;

  list_for_each_entry(inode, &sbi->sb->s_inodes, i_sb_list) {
   struct dtfs_inode *di = DTFS_I(inode);
   u64 fh;

   if (n >= DTFS_FH_PURGE_MAX || ++scanned > 4096)
    break;
  if (!S_ISREG(inode->i_mode) ||
      (inode->i_state & (I_FREEING | I_WILL_FREE)))
   continue;
  if (!igrab(inode))
   continue;
  fh = READ_ONCE(di->read_fh);
  if (!fh || READ_ONCE(di->read_fh_refs) ||
      cmpxchg64(&di->read_fh, fh, 0) != fh) {
   iput(inode);
   continue;
  }
   batch[n].inode = inode;
   batch[n].fh = fh;
   n++;
  }
 }
 spin_unlock(&sbi->sb->s_inode_list_lock);
 for (i = 0; i < n; i++) {
  dtfs_queue_close(batch[i].inode, batch[i].fh);
  iput(batch[i].inode);
 }
 return n;
}
static u64 dtfs_read_fh_open(struct inode *inode, int *err, bool allow_purge)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 __be64 fh;
 size_t len = 0;
 u64 opened;
 int ret;

 *err = 0;
 /* B10 w16: a latched-dead plane gets no handle-repair round trip either;
  * the read fails EIO at once instead of paying OPEN's transport budget. */
 if (dtfs_read_plane_maybe_recover(sbi)) {
  *err = -EIO;
  return 0;
 }
 if (time_before(jiffies, READ_ONCE(sbi->wb_emfile_until))) {
  atomic64_inc(&sbi->ev_emfile_backoff);
  *err = -EAGAIN;
  return 0;
 }
 if (READ_ONCE(dtfs_param_open_emfile_n)) {
  unsigned int v = READ_ONCE(dtfs_param_open_emfile_n);

  while (v && cmpxchg(&dtfs_param_open_emfile_n, v, v - 1) != v)
   v = READ_ONCE(dtfs_param_open_emfile_n);
  if (v) {
   atomic64_inc(&sbi->ev_open_emfile);
   atomic64_inc(&sbi->ev_read_handle_retry_err);
   WRITE_ONCE(sbi->wb_emfile_until, jiffies + msecs_to_jiffies(100));
   *err = -EAGAIN;
   return 0;
  }
 }
 /* B10 w16: the journal gate is a wire-backed wait (the CREATE record must be
  * applied server-side).  The read path may run it from a faulting task
  * (sync readahead) or from a read worker, where signal_pending() is never
  * true and a deadline-less gate would pin the lane forever on a dead
  * server.  Bound it by the transport budget and surface the bounded
  * retryable -EAGAIN. */
 ret = dtfs_meta_gate_until(inode, jiffies + DTFS_TIMEOUT);
 if (ret) {
  /* A client-created ino has no server inode until its CREATE record is
   * applied; surface the gate error (e.g. -EAGAIN under admission
   * pressure) instead of the batch placeholder -EBADF. */
  *err = ret;
  return 0;
 }
 {
  int attempt;

  for (attempt = 0; attempt < 2; attempt++) {
   ret = dtfs_rpc(sbi->sb, DTFS_OPEN, inode->i_ino, 0, 0, 0, O_RDONLY,
                  NULL, 0, &fh, sizeof(fh), &len);
   if (!ret || (ret != -EMFILE && ret != -EBUSY))
    break;
   /* Review F2: server handle pressure -- release idle cached handles
    * once and retry this OPEN; a third state (still refused) falls into
    * the bounded backoff below. */
   if (attempt == 0 && allow_purge && dtfs_read_fh_release_idle(sbi))
    continue;
   break;
  }
 }
 if (!ret && (len != sizeof(fh) || !be64_to_cpu(fh)))
  ret = -EPROTO;
 if (ret) {
  if (ret == -EMFILE || ret == -EBUSY) {
   atomic64_inc(&sbi->ev_open_emfile);
   WRITE_ONCE(sbi->wb_emfile_until, jiffies + msecs_to_jiffies(100));
   *err = -EAGAIN;
   return 0;
  }
  dtfs_read_plane_fault(sbi, ret);
  *err = ret;
  return 0;
 }
 opened = be64_to_cpu(fh);
 if (READ_ONCE(DTFS_I(inode)->epoch) != READ_ONCE(sbi->claim_epoch)) {
  /* H22/H27: the OPEN may have completed a reconnect whose CLAIM moved
   * the epoch; the fresh handle may already address a reused ino. */
  dtfs_queue_close(inode, opened);
  *err = -ESTALE;
  return 0;
 }
 {
  u64 use = dtfs_read_fh_install(inode, opened);

  /* K2: install refused because the claim epoch moved under it. */
  if (!use && READ_ONCE(DTFS_I(inode)->epoch) !=
      READ_ONCE(sbi->claim_epoch))
   *err = -ESTALE;
  return use;
 }
}

static bool dtfs_read_handle_error(int ret)
{
 return ret == -EBADF || ret == -ENOENT || ret == -ESTALE;
}
/* A read whose data handle died between enqueue and dispatch (the fd was
 * closed, an eviction closed the pooled read handle, or a server mount-lease
 * lapse closed every handle of the mount) is retried once through the
 * inode's repairable read-handle cache: the cached handle is preferred, a
 * dead one is discarded and ONE fresh OPEN installs the replacement, and
 * the repaired handle stays cached for every later request of the inode.
 * Only EBADF/ENOENT/ESTALE mean handle death; EMFILE/EBUSY arm the sb-wide
 * backoff (dtfs_read_fh_open) and stay retryable.  Field evidence: docker
 * image builds produced EBADF bursts here; dpkg's buffered writes to a page
 * that was not yet in the cache inherited the EBADF and aborted the build;
 * a >120 s lease lapse degraded sequential read-back to ~0.2 MB/s because
 * every page paid OPEN+READ+CLOSE. */
static void dtfs_read_retry_handle(struct dtfs_sb *sbi,
                                   struct dtfs_read_req **reqs,
                                   unsigned int count)
{
 struct dtfs_slot_pool *pool = dtfs_data_pool(sbi);
 unsigned int i;

 /* Under STATELESS_DATA (fh=0 on data_slots), never issue server OPEN:
  * transport retries already ran in dtfs_read_chunk() on data_slots. */
 if (dtfs_stateless_data(sbi))
  return;

 for (i = 0; i < count; i++) {
  struct dtfs_read_req *req = reqs[i];
  struct inode *inode;
  struct dtfs_inode *di;
  struct dtfs_slot *slot;
  size_t len = 0;
  u64 fh = 0;
  int ret = 0, oerr = 0;
  bool opened_fresh = false;

  if (!dtfs_read_handle_error(req->result))
   continue;
  /* B10 w16: a latched-dead plane fails the request at once; a handle
   * repair round trip would only buy another full transport budget. */
  if (dtfs_read_plane_dead(sbi)) {
   req->result = -EIO;
   atomic64_inc(&sbi->ev_read_plane_dead_fails);
   continue;
  }
  if (READ_ONCE(req->epoch) != READ_ONCE(sbi->claim_epoch)) {
   /* The server restarted since this request was queued; ino numbers are
    * reused from the root again, so reopening by ino could read an
    * unrelated file into this inode's page.  Leave the original error. */
   atomic64_inc(&sbi->ev_read_handle_retry_err);
   continue;
  }
  inode = ilookup(sbi->sb, req->ino);
  if (!inode) {
   /* The inode is already gone; nobody owns the cache to repair. */
   atomic64_inc(&sbi->ev_read_handle_retry_err);
   continue;
  }
  di = DTFS_I(inode);
  /* An unlinked/reaped inode surfaces ENOENT once: without the cooldown
   * every page of the file would drive its own OPEN repair loop. */
  if (time_before(jiffies, READ_ONCE(di->read_fh_enoent_until))) {
   req->result = -ENOENT;
   atomic64_inc(&sbi->ev_read_handle_retry_err);
   iput(inode);
   continue;
  }
  for (;;) {
   unsigned long rdeadline;
   unsigned int rattempt;

   fh = dtfs_read_fh_get(inode);
   if (!fh) {
    if (opened_fresh) {
     /* The fresh handle died as well: deterministic, surface the last
      * READ error instead of looping repairs. */
     req->result = ret ? ret : -EBADF;
     atomic64_inc(&sbi->ev_read_handle_retry_err);
     break;
    }
    fh = dtfs_read_fh_open(inode, &oerr, true);
    if (!fh) {
     if (oerr == -ENOENT)
      WRITE_ONCE(di->read_fh_enoent_until, jiffies + HZ);
     if (oerr)
      req->result = oerr;
     dtfs_read_plane_fault(sbi, oerr);
     atomic64_inc(&sbi->ev_read_handle_retry_err);
     break;
    }
    opened_fresh = true;
   }
   rdeadline = jiffies + DTFS_TIMEOUT;
   rattempt = 0;
reread:
   slot = dtfs_begin_op_pool(sbi->sb, pool, DTFS_READ, rdeadline);
   if (IS_ERR(slot)) {
    ret = PTR_ERR(slot);
    if (!READ_ONCE(req->abandoned) &&
        (dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
        ++rattempt < max_t(unsigned int, 4U, pool->slots_count + 2U) &&
        time_before(jiffies, rdeadline)) {
     atomic64_inc(&sbi->ev_reconnect_retries);
     goto reread;
    }
    req->result = ret;
    dtfs_read_plane_fault(sbi, req->result);
    atomic64_inc(&sbi->ev_read_handle_retry_err);
    break;
   }
   ret = dtfs_exchange(sbi, slot, DTFS_READ, req->ino, fh, req->offset,
                       req->size, 0, 0, &len);
   if (!ret)
    dtfs_read_plane_ok(sbi);   /* a READ reply proves the plane is alive */
   if (!ret && len > req->size)
    ret = -EPROTO;
   if (!ret && !READ_ONCE(req->abandoned)) {
    req->result = 0;
    dtfs_read_store(req, slot->buffer, len);
    if (!req->result) {
     req->length = len;
     atomic64_inc(&sbi->ev_read_handle_retries);
    }
   } else if (ret) {
    req->result = ret;
   }
   dtfs_slot_put(sbi, slot);
   if (!ret)
    break;   /* success (or an abandoned request: nothing to surface) */
   if (dtfs_read_handle_error(ret)) {
    /* The handle we just used is dead; drop it from the cache and allow
     * exactly one fresh OPEN inside this repair. */
    dtfs_read_fh_discard(inode, fh);
    if (!READ_ONCE(req->abandoned) && !opened_fresh) {
     fh = 0;
     continue;
    }
    if (ret == -ENOENT)
     WRITE_ONCE(di->read_fh_enoent_until, jiffies + HZ);
    atomic64_inc(&sbi->ev_read_handle_retry_err);
    break;
   }
   /* Same transparent recovery as dtfs_read_chunk(): the fresh handle
    * makes the resend safe; a reset before the server saw the frame costs
    * nothing, and a lost reply is harmless for a READ. */
   if (!READ_ONCE(req->abandoned) && dtfs_transport_retryable(ret) &&
       ++rattempt < max_t(unsigned int, 4U, pool->slots_count + 2U) &&
       time_before(jiffies, rdeadline)) {
    atomic64_inc(&sbi->ev_reconnect_retries);
    goto reread;
   }
   dtfs_read_plane_fault(sbi, ret);
   atomic64_inc(&sbi->ev_read_handle_retry_err);
   break;
  }
  iput(inode);
 }
}
static void dtfs_read_work(struct work_struct *work)
{
 struct dtfs_read_worker *rw = container_of(work, struct dtfs_read_worker, work);
 struct dtfs_sb *sbi = rw->sbi;
 struct dtfs_read_req *reqs[DTFS_BATCH_MAX_ITEMS];
 struct dtfs_read_req *req, *tmp;
 unsigned int count, i, take, taken = 0;
 LIST_HEAD(local);
 int ret;

 /* Rank 10 (A10): take a BOUNDED share of the queue per run.  A
  * whole-queue splice let the first worker to wake own every queued
  * request (the siblings then woke to an empty queue and returned), so a
  * burst of faults collapsed onto one worker's serial READ stream; the
  * cap spreads it over the cohort as concurrent READ frames. */
 take = READ_ONCE(dtfs_read_splice_max);
 spin_lock(&sbi->read_lock);
 while (!list_empty(&sbi->read_queue) && (!take || taken < take)) {
  req = list_first_entry(&sbi->read_queue, struct dtfs_read_req, node);
  list_del_init(&req->node);
  list_add_tail(&req->node, &local);
  taken++;
 }
 spin_unlock(&sbi->read_lock);
 if (list_is_singular(&local) &&
     atomic_read(&sbi->read_inflight) > 1 && !READ_ONCE(sbi->stopping) &&
     /* Rank 10: a handle-less request is served by the by-ino retry path
      * (a guaranteed single READ), never by a batch -- unless the split data
      * channel negotiates STATELESS_DATA (fh==0 rides READ_BATCH directly). */
     (dtfs_stateless_data(sbi) ||
      list_first_entry(&local, struct dtfs_read_req, node)->fh)) {
  /* Coalescing grace: a lone request usually means a readahead run is in
   * progress whose sibling pages arrive within microseconds.  Wait once,
   * briefly, so the READ_BATCH(31) frame forms instead of paying one RPC
   * per page; bounded so an isolated fault only pays ~20-60us.  (Cohort
   * batches had essentially never formed: read_batches/read_ops ~0.1%.) */
  usleep_range(20, 60);
  spin_lock(&sbi->read_lock);
  while (!list_empty(&sbi->read_queue) && (!take || taken < take)) {
   req = list_first_entry(&sbi->read_queue, struct dtfs_read_req, node);
   list_del_init(&req->node);
   list_add_tail(&req->node, &local);
   taken++;
  }
  spin_unlock(&sbi->read_lock);
 }
 while (!list_empty(&local)) {
  unsigned int limit = dtfs_read_batch_count();
  u64 now, begin;
  count = 0;
  list_for_each_entry_safe(req, tmp, &local, node) {
   if (count == limit)
    break;
   list_del_init(&req->node);
   reqs[count++] = req;
  }
  if (!count)
   break;
  if (READ_ONCE(sbi->stopping)) {
   for (i = 0; i < count; i++)
    dtfs_read_finish(reqs[i], -ESHUTDOWN, 0);
   continue;
  }
  /* Cohort queue wait: enqueue -> dispatch.  One clock read for the batch
   * keeps the accounting cheap. */
  now = ktime_get_ns();
  for (i = 0; i < count; i++) {
   u64 waited = now - reqs[i]->queued_ns;
   atomic64_add(waited, &sbi->ev_read_queue_ns);
   if (waited > atomic64_read(&sbi->ev_read_queue_ns_max))
    atomic64_set(&sbi->ev_read_queue_ns_max, waited);
  }
  atomic64_add(count, &sbi->ev_read_requests);
  /* A20: node-level read cache.  Hits are served locally (their queue wait
   * was already accounted); only misses go on the wire.  Phase 4: an rcache
   * miss consults the node-level disk tier first; its hits also refill the
   * rcache.  G11 W2: the staging area is newer than every server-side cache,
   * so it is consulted first; a staged page that cannot be read fails the
   * request (never an older server answer). */
  {
   unsigned int misses = 0;
   for (i = 0; i < count; i++) {
    int sret = dtfs_stage_serve(sbi, reqs[i]);

    if (sret > 0) {
     dtfs_read_finish(reqs[i], 0, reqs[i]->length);
     continue;
    }
    if (sret < 0) {
     dtfs_read_finish(reqs[i], sret, 0);
     continue;
    }
    if (dtfs_rcache_serve(sbi, reqs[i]))
     dtfs_read_finish(reqs[i], 0, reqs[i]->length);
    else if (dtfs_disk_serve(sbi, reqs[i]))
     dtfs_read_finish(reqs[i], 0, reqs[i]->length);
    else
     reqs[misses++] = reqs[i];
   }
   count = misses;
   if (!count)
    continue;
  }
  /* Local-first opens carry no server handle (fh==0).  Route those requests
   * straight through the by-ino retry path unless the split data channel
   * negotiated DTFS_CAP_STATELESS_DATA (where fh==0 rides READ/READ_BATCH
   * directly to dtfs-clientd without any server OPEN). */
  if (!dtfs_stateless_data(sbi)) {
   struct dtfs_read_req *noh[DTFS_BATCH_MAX_ITEMS];
   unsigned int keep = 0, nh = 0;

   for (i = 0; i < count; i++) {
    if (reqs[i]->fh) {
     reqs[keep++] = reqs[i];
     continue;
    }
    reqs[i]->result = -EBADF;
    reqs[i]->length = 0;
    noh[nh++] = reqs[i];
   }
   if (nh) {
    dtfs_read_retry_handle(sbi, noh, nh);
    for (i = 0; i < nh; i++) {
     if (!noh[i]->result) {
      dtfs_rcache_fill(sbi, noh[i]);
      dtfs_disk_fill(sbi, noh[i]);
     }
     dtfs_read_finish(noh[i], noh[i]->result, noh[i]->length);
    }
   }
   count = keep;
   if (!count)
    continue;
  }
  /* B10 w16: every cache tier above missed and the plane is latched dead --
   * fail the batch at the wire boundary instead of paying another transport
   * budget per request.  Staged/rcache/disk hits above are unaffected, so a
   * cut network still serves staged bytes. */
  if (dtfs_read_plane_maybe_recover(sbi)) {
   atomic64_add(count, &sbi->ev_read_plane_dead_fails);
   for (i = 0; i < count; i++)
    dtfs_read_finish(reqs[i], -EIO, 0);
   continue;
  }
  begin = ktime_get_ns();
  ret = dtfs_read_chunk(sbi, reqs, count);
  now = ktime_get_ns() - begin;
  atomic64_add(now, &sbi->ev_read_dispatch_ns);
  if (now > atomic64_read(&sbi->ev_read_dispatch_ns_max))
   atomic64_set(&sbi->ev_read_dispatch_ns_max, now);
  atomic64_inc(&sbi->ev_read_batches);
  if (!dtfs_stateless_data(sbi) && ret && dtfs_read_handle_error(ret)) {
   /* Frame-level handle death (single READ): give every request the
    * error and retry each through a fresh handle. */
   for (i = 0; i < count; i++) {
    reqs[i]->result = ret;
    reqs[i]->length = 0;
   }
   dtfs_read_retry_handle(sbi, reqs, count);
   ret = 0;
  } else if (!dtfs_stateless_data(sbi) && !ret) {
   /* Per-item handle deaths in a batch reply. */
   dtfs_read_retry_handle(sbi, reqs, count);
  }
  for (i = 0; i < count; i++) {
   if (ret) {
    dtfs_read_finish(reqs[i], ret, 0);
   } else {
    if (!reqs[i]->result) {
     dtfs_rcache_fill(sbi, reqs[i]);
     dtfs_disk_fill(sbi, reqs[i]);
    }
    dtfs_read_finish(reqs[i], reqs[i]->result, reqs[i]->length);
   }
  }
 }
 /* A10 Rank 10 cap (review F1; K7: comment corrected per stability
  * review 2): schedule_work() coalesces onto a PENDING run and queues a
  * fresh run when the item is RUNNING, but a request enqueued after this
  * run's last take and before it returns can still race the wake and
  * strand with no runnable owner.  Guaranteeing one scheduled run per
  * non-empty queue end is what makes ownership structural: re-arm self
  * whenever the shared queue still holds work (every re-run removes at
  * least one request, so the loop is bounded). */
 if (!READ_ONCE(sbi->stopping)) {
  bool more;

  spin_lock(&sbi->read_lock);
  more = !list_empty(&sbi->read_queue);
  spin_unlock(&sbi->read_lock);
  if (more)
   queue_work(system_unbound_wq, &rw->work);
 }
}
/* ================= local-first metadata (2026-11-12) =================
 * 独占 claim 单写者下，命名空间与属性变更本地即时完成，经 journal 异步
 * 应用到服务端；服务端只在屏障（umount）与快照/克隆时被要求追平。设计见
 * todo/a23-local-first-metadata-design-20261112.md。
 *
 * G11 W1 (2026-11-18): the journal gate is no longer hard-wired to the
 * exclusive claim.  A shared mount opts in with local_meta=on and must be
 * granted both LOCAL_META (epoch source is its shared claim) and
 * JOURNAL_V2 (frame-generation fence + multi-writer conflict errnos);
 * without those it stays on one synchronous RPC per metadata op.  Exclusive
 * mounts keep today's default-on behavior unchanged.  The exclusive-only
 * fast paths (dcache authority, directory/timestamp local maintenance,
 * cache-first fsync) do NOT follow this gate — see dtfs_local_dir_fastpath
 * and dtfs_cache_first. */
#define DTFS_JOURNAL_WATERMARK (32U * 1024U * 1024U)
/* B14 window 8: the watermark is the backpressure knee where the server's
 * journal-apply rate becomes the client's create/unlink rate.  Runtime-
 * writable so a VM window can reproduce a large directory's knee at a
 * smaller N (0 = 32 MiB default). */
static unsigned long long dtfs_journal_watermark_bytes;
module_param_named(journal_watermark_bytes, dtfs_journal_watermark_bytes, ullong, 0644);
MODULE_PARM_DESC(journal_watermark_bytes, "journal backpressure watermark in bytes (0 = 32 MiB)");
static u64 dtfs_journal_watermark(void)
{
	unsigned long long v = READ_ONCE(dtfs_journal_watermark_bytes);

	return v ? (u64)v : (u64)DTFS_JOURNAL_WATERMARK;
}
/* NOTE (measured 2026-11-12): a 3 ms append-side coalescing grace was tried
 * and reverted -- fewer journal frames, but application lagged behind the
 * appends, so thousands of create-gates (wb_ensure per new inode) each paid
 * an extra expedited round trip: A4 11.8 s -> 15.7 s.  Frames are cheaper
 * than gate stalls; appends arm the worker immediately. */

static bool dtfs_journal_ok(struct dtfs_sb *sbi)
{
 if (!sbi->caps_done || !(sbi->caps_granted & DTFS_CAP_LOCAL_META))
  return false;
 if (!sbi->claim_done || sbi->claim_unsupported)
  return false;
 /* K-P0-1: recalled mounts must drop local-meta journal / snapshot mode so
  * readdir/lookup/mutations go directly to server RPCs cleanly. */
 if (READ_ONCE(sbi->coherence_shared))
  return false;
 if (!dtfs_is_single_writer(sbi)) {
  /* Shared mounts: explicit switch plus the multi-writer guard contract. */
  if (!sbi->local_meta_opt ||
      !(sbi->caps_granted & DTFS_CAP_JOURNAL_V2))
   return false;
 }
 return READ_ONCE(sbi->journal_initialized) && !READ_ONCE(sbi->stopping);
}

/* ---- journal ---- */
#define DTFS_JOURNAL_RUN_MAX_BATCHES 8U
static void dtfs_journal_work(struct work_struct *work);

static int dtfs_journal_append(struct dtfs_sb *sbi, u32 type, const void *body,
                               u32 blen, u64 *seq_out)
{
 struct dtfs_journal_rec *rec;
 unsigned int max_items, qcount;
 u64 charge = roundup_pow_of_two(sizeof(*rec) + blen);
 s64 qbytes;
 bool full;
 int ret;

 ret = dtfs_hard_dirty_admit(sbi, charge);
 if (ret)
  return ret;
 ret = dtfs_charge_admit(sbi, charge, false);
 if (ret)
  return ret;
 rec = kvmalloc(sizeof(*rec) + blen, GFP_NOFS | __GFP_NOWARN);
 if (!rec) {
  dtfs_unreserve(sbi, charge);
  return -ENOMEM;
 }
 rec->type = type;
 rec->body_len = blen;
 rec->budget_charge = charge;
 rec->drop_err = 0;
 memcpy(rec->body, body, blen);
 /* Bounded backpressure: wait at most journal_admit_ms (default 30s) and wake
  * immediately if the journal link trips fail-fast (no unbounded D/S hang). */
 if (atomic64_read(&sbi->journal_bytes) > dtfs_journal_watermark()) {
  unsigned int admit_ms = clamp_t(uint, READ_ONCE(dtfs_journal_admit_ms),
                                  100U, 300000U);
  long rem;
  int jerr;

  atomic64_inc(&sbi->ev_journal_waits);
  rem = wait_event_interruptible_timeout(
    sbi->journal_space,
    atomic64_read(&sbi->journal_bytes) <= dtfs_journal_watermark() ||
    READ_ONCE(sbi->stopping) ||
    dtfs_journal_tripped_err(sbi) != 0,
    msecs_to_jiffies(admit_ms));
  if (rem < 0) {
   dtfs_unreserve(sbi, charge);
   kvfree(rec);
   return -ERESTARTSYS;
  }
  jerr = dtfs_journal_tripped_err(sbi);
  if (jerr) {
   dtfs_unreserve(sbi, charge);
   kvfree(rec);
   return jerr;
  }
  if (rem == 0 && atomic64_read(&sbi->journal_bytes) > dtfs_journal_watermark()) {
   dtfs_unreserve(sbi, charge);
   kvfree(rec);
   return -EBUSY;
  }
 }
 spin_lock(&sbi->journal_lock);
 if (READ_ONCE(sbi->stopping) || !sbi->journal_initialized || !sbi->journal_wq) {
  spin_unlock(&sbi->journal_lock);
  dtfs_unreserve(sbi, charge);
  kvfree(rec);
  return -ESHUTDOWN;
 }
 rec->seq = 0;
 rec->epoch = READ_ONCE(sbi->claim_epoch);   /* H28: generation stamp */
 list_add_tail(&rec->node, &sbi->journal_queue);
 qcount = ++sbi->journal_queued;
 atomic64_inc(&sbi->journal_enq);
 qbytes = atomic64_add_return(DTFS_JOURNAL_REC_HDR + blen, &sbi->journal_bytes);
 rec->seq = atomic64_read(&sbi->journal_enq);
 max_items = sbi->journal_big_ok ? DTFS_JOURNAL_BIG_ITEMS : DTFS_JOURNAL_MAX_ITEMS;
 full = qcount >= max_items || qbytes >= (s64)DTFS_JOURNAL_MAX_BYTES;
 spin_unlock(&sbi->journal_lock);
 if (full || atomic64_read(&sbi->journal_urgent_seq) >= (s64)rec->seq) {
  mod_delayed_work(sbi->journal_wq, &sbi->journal_work, 0);
 } else {
  unsigned int bms = READ_ONCE(dtfs_journal_batch_ms);

  queue_delayed_work(sbi->journal_wq, &sbi->journal_work,
                     bms ? msecs_to_jiffies(min_t(uint, bms, 50U)) : 0);
 }
 *seq_out = rec->seq;
 return 0;
}

static int dtfs_journal_append_mtime(struct dtfs_sb *sbi, struct inode *inode,
                                     u64 snap_gen, bool nowait,
                                     const void *body, u32 blen, u64 *seq_out)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_journal_rec *rec;
 unsigned int max_items, qcount;
 u64 charge = roundup_pow_of_two(sizeof(*rec) + blen);
 s64 qbytes;
 bool full;

 *seq_out = 0;
 if (!nowait && !(current->flags & PF_MEMALLOC)) {
  int cret = dtfs_charge_admit(sbi, charge, false);
  if (cret)
   return cret;
 } else if (dtfs_reserve(sbi, charge)) {
  charge = 0;
 }
 rec = kvmalloc(sizeof(*rec) + blen, GFP_NOFS | __GFP_NOWARN);
 if (!rec) {
  if (charge)
   dtfs_unreserve(sbi, charge);
  return -ENOMEM;
 }
 rec->type = DTFS_J_SETATTR;
 rec->body_len = blen;
 rec->budget_charge = charge;
 rec->drop_err = 0;
 memcpy(rec->body, body, blen);
 if (!nowait && !(current->flags & PF_MEMALLOC) &&
     atomic64_read(&sbi->journal_bytes) > dtfs_journal_watermark()) {
  unsigned int admit_ms = clamp_t(uint, READ_ONCE(dtfs_journal_admit_ms),
                                  100U, 300000U);
  long rem;
  int jerr;

  atomic64_inc(&sbi->ev_journal_waits);
  rem = wait_event_interruptible_timeout(
    sbi->journal_space,
    atomic64_read(&sbi->journal_bytes) <= dtfs_journal_watermark() ||
    READ_ONCE(sbi->stopping) ||
    dtfs_journal_tripped_err(sbi) != 0,
    msecs_to_jiffies(admit_ms));
  if (rem < 0) {
   if (charge)
    dtfs_unreserve(sbi, charge);
   kvfree(rec);
   return -ERESTARTSYS;
  }
  jerr = dtfs_journal_tripped_err(sbi);
  if (jerr) {
   if (charge)
    dtfs_unreserve(sbi, charge);
   kvfree(rec);
   return jerr;
  }
  if (rem == 0 && atomic64_read(&sbi->journal_bytes) > dtfs_journal_watermark()) {
   if (charge)
    dtfs_unreserve(sbi, charge);
   kvfree(rec);
   return -EBUSY;
  }
 }
 spin_lock(&sbi->journal_lock);
 if (READ_ONCE(sbi->stopping) || !sbi->journal_initialized || !sbi->journal_wq) {
  spin_unlock(&sbi->journal_lock);
  if (charge)
   dtfs_unreserve(sbi, charge);
  kvfree(rec);
  return -ESHUTDOWN;
 }
 if (READ_ONCE(di->mtime_gen) != snap_gen) {
  if (blen >= 8 + sizeof(struct dtfs_setattr)) {
   u32 v = get_unaligned_be32(rec->body + 8);
   v &= ~32U;
   if (!v) {
    spin_unlock(&sbi->journal_lock);
    if (charge)
     dtfs_unreserve(sbi, charge);
    kvfree(rec);
    return 0;
   }
   put_unaligned_be32(v, rec->body + 8);
  }
 }
 rec->seq = 0;
 rec->epoch = READ_ONCE(sbi->claim_epoch);
 list_add_tail(&rec->node, &sbi->journal_queue);
 qcount = ++sbi->journal_queued;
 atomic64_inc(&sbi->journal_enq);
 qbytes = atomic64_add_return(DTFS_JOURNAL_REC_HDR + blen, &sbi->journal_bytes);
 rec->seq = atomic64_read(&sbi->journal_enq);
 max_items = sbi->journal_big_ok ? DTFS_JOURNAL_BIG_ITEMS : DTFS_JOURNAL_MAX_ITEMS;
 full = qcount >= max_items || qbytes >= (s64)DTFS_JOURNAL_MAX_BYTES;
 spin_unlock(&sbi->journal_lock);
 if (full || atomic64_read(&sbi->journal_urgent_seq) >= (s64)rec->seq) {
  mod_delayed_work(sbi->journal_wq, &sbi->journal_work, 0);
 } else {
  unsigned int bms = READ_ONCE(dtfs_journal_batch_ms);

  queue_delayed_work(sbi->journal_wq, &sbi->journal_work,
                     bms ? msecs_to_jiffies(min_t(uint, bms, 50U)) : 0);
 }
 *seq_out = rec->seq;
 return 0;
}

static void dtfs_mtime_flush(struct inode *inode, bool nowait)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);
 struct timespec64 snap_ts;
 u64 snap_gen;

 if (!dtfs_write_mtime_cap(sbi) ||
     !(dtfs_journal_ok(sbi) || (dtfs_local_dir_fastpath(sbi) && sbi->fsync_memory)))
  return;
 if (!READ_ONCE(di->mtime_dirty))
  return;
 spin_lock(&di->mtime_lock);
 if (!di->mtime_dirty) {
  spin_unlock(&di->mtime_lock);
  return;
 }
 snap_gen = di->mtime_gen;
 snap_ts = inode_get_mtime(inode);
 di->mtime_dirty = false;
 spin_unlock(&di->mtime_lock);

 if (dtfs_journal_ok(sbi)) {
  struct dtfs_setattr jwire = {0};
  u8 jb[8 + sizeof(jwire) + 4];
  u64 jseq = 0;
  int jret;

  jwire.valid = cpu_to_be32(32);
  jwire.mtime_ns = cpu_to_be64(timespec64_to_ns(&snap_ts));
  put_unaligned_be64(inode->i_ino, jb);
  memcpy(jb + 8, &jwire, sizeof(jwire));
  put_unaligned_be32(0, jb + 8 + sizeof(jwire));
  jret = dtfs_journal_append_mtime(sbi, inode, snap_gen, nowait,
                                   jb, sizeof(jb), &jseq);
  if (jret) {
   spin_lock(&di->mtime_lock);
   if (di->mtime_gen == snap_gen)
    di->mtime_dirty = true;
   spin_unlock(&di->mtime_lock);
   return;
  }
  if (jseq) {
   WRITE_ONCE(di->attr_seq, jseq);
   dtfs_journal_note_setattr(sbi, jseq);
  }
 } else {
  struct iattr ia = {
   .ia_valid = ATTR_MTIME,
   .ia_mtime = snap_ts,
  };
  dtfs_attr_sync_enqueue_guarded(sbi, inode, &ia, true, snap_gen);
 }
}

static bool dtfs_journal_disconnect_err(int err)
{
 return dtfs_transport_retryable(err) || err == -ESHUTDOWN;
}
static void dtfs_journal_note_ok(struct dtfs_sb *sbi)
{
 if (atomic_read(&sbi->journal_conn_fails) != 0) {
  atomic_set(&sbi->journal_conn_fails, 0);
  WRITE_ONCE(sbi->journal_last_err, 0);
 }
}
static void dtfs_journal_note_fail(struct dtfs_sb *sbi, int err)
{
 if (!dtfs_journal_disconnect_err(err))
  return;
 WRITE_ONCE(sbi->journal_last_err, err);
 atomic_inc(&sbi->journal_conn_fails);
 wake_up_all(&sbi->journal_progress);
 wake_up_all(&sbi->journal_space);
}
static int dtfs_journal_tripped_err(struct dtfs_sb *sbi)
{
 unsigned int thresh = clamp_t(unsigned int,
                               READ_ONCE(dtfs_journal_fail_fast),
                               1U, 32U);

 if (atomic_read(&sbi->journal_conn_fails) >= (int)thresh) {
  int err = READ_ONCE(sbi->journal_last_err);

  return (err < 0 && dtfs_wb_retryable(err)) ? err : -ENOTCONN;
 }
 return 0;
}
/* Wait until every appended record has been applied server-side.  Used
 * before directory snapshots (server state must include our local changes)
 * and by the umount barrier. */
static int dtfs_journal_sync(struct dtfs_sb *sbi)
{
 u64 target = atomic64_read(&sbi->journal_enq);
 unsigned long deadline = jiffies + DTFS_TIMEOUT;
 int jerr;

 while (atomic64_read(&sbi->journal_applied) < target) {
  if (READ_ONCE(sbi->stopping) && !sbi->journal_initialized)
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -EINTR;
  jerr = dtfs_journal_tripped_err(sbi);
  if (jerr)
   return jerr;
  /* A dead server must not wedge the umount barrier (P0): give the
   * worker the same bounded budget the data barrier uses. */
  if (time_after_eq(jiffies, deadline))
   return -ETIMEDOUT;
  /* A waiter must not sit out the coalescing grace: move the pending timer
    * to now (safe for waiters; only appends use the starvation-free queue
    * variant). */
  dtfs_journal_mark_urgent(sbi, target);
  wait_event_interruptible_timeout(sbi->journal_progress,
                                   atomic64_read(&sbi->journal_applied) >= target ||
                                   READ_ONCE(sbi->stopping) ||
                                   dtfs_journal_tripped_err(sbi) != 0,
                                   msecs_to_jiffies(50));
 }
 if (atomic64_read(&sbi->journal_applied) >= atomic64_read(&sbi->journal_enq))
  WRITE_ONCE(sbi->unlink_pending_since, 0);
 return 0;
}

/* Wait until journal sequence @seq has been applied server-side.  Used by
 * dtfs_meta_gate_until() (create_seq) and dtfs_release() (max(create_seq,
 * attr_seq), P2-11). */
static int dtfs_meta_gate_seq_until(struct dtfs_sb *sbi, u64 seq,
                                    unsigned long deadline)
{
 int jerr;

 if (!seq || atomic64_read(&sbi->journal_applied) >= (s64)seq)
  return 0;
 /* During umount/stop or when the journal link has tripped fail-fast,
  * fail immediately so PG_writeback and s_umount are released. */
 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return -ESHUTDOWN;
 jerr = dtfs_journal_tripped_err(sbi);
 if (jerr) {
  atomic64_inc(&sbi->ev_meta_gate_fastfail);
  return jerr;
 }
 atomic64_inc(&sbi->ev_journal_gate);
 for (;;) {
  unsigned long drain_cap;

  if (atomic64_read(&sbi->journal_applied) >= (s64)seq)
   return 0;
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
   return -ESHUTDOWN;
  if (signal_pending(current))
   return -ERESTARTSYS;
  jerr = dtfs_journal_tripped_err(sbi);
  if (jerr) {
   atomic64_inc(&sbi->ev_meta_gate_fastfail);
   return jerr;
  }
  drain_cap = READ_ONCE(sbi->drain_deadline);
  if (drain_cap && time_after_eq(jiffies, drain_cap)) {
   atomic64_inc(&dtfs_pool.meta_gate_timeout);
   return -ETIMEDOUT;
  }
  if (deadline && time_after_eq(jiffies, deadline)) {
   atomic64_inc(&dtfs_pool.meta_gate_timeout);
   return -EAGAIN;
  }
  dtfs_journal_mark_urgent(sbi, seq);
  wait_event_interruptible_timeout(sbi->journal_progress,
                                   atomic64_read(&sbi->journal_applied) >= (s64)seq ||
                                   READ_ONCE(sbi->stopping) ||
                                   READ_ONCE(sbi->umounting) ||
                                   dtfs_journal_tripped_err(sbi) != 0,
                                   msecs_to_jiffies(50));
 }
}
static int dtfs_meta_gate_until(struct inode *inode, unsigned long deadline)
{
 return dtfs_meta_gate_seq_until(DTFS_SB(inode->i_sb),
                                 READ_ONCE(DTFS_I(inode)->create_seq),
                                 deadline);
}
static int dtfs_meta_gate(struct inode *inode)
{
	/* Bound foreground meta_gate waits by DTFS_TIMEOUT (30s) so server
	 * dirty-age backpressure (-EBUSY on DTFS_JOURNAL) cannot stall VFS
	 * operations holding dir->i_rwsem/inode->i_rwsem indefinitely and
	 * trigger Linux kernel hung_task warnings (>120s in D state). */
	int ret = dtfs_meta_gate_until(inode, jiffies + DTFS_TIMEOUT);

	return ret == -EAGAIN ? -ETIMEDOUT : ret;
}

static void dtfs_journal_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(to_delayed_work(work),
                                    struct dtfs_sb, journal_work);
 struct dtfs_journal_rec *small_batch[DTFS_JOURNAL_MAX_ITEMS];
 struct dtfs_journal_rec **heap = NULL;
 unsigned int batch_run;
 bool more = false;

 /* 2026-11-19 mark-delete: a server that granted JOURNAL_BIG accepts up to
  * DTFS_JOURNAL_BIG_ITEMS records per frame (payload-bound); delete storms
  * amortise one RTT over more unlink records. */
 if (sbi->journal_big_ok)
  heap = kvmalloc_array(DTFS_JOURNAL_BIG_ITEMS, sizeof(*heap),
                        GFP_NOFS | __GFP_NOWARN);

 /* K-P1-2: drain in a bounded multi-frame loop yielding via cond_resched(),
  * and re-arm via mod_delayed_work(..., 0) if records remain so an append's
  * 2ms coalescing timer can never stall an active drain burst. */
 for (batch_run = 0; batch_run < DTFS_JOURNAL_RUN_MAX_BATCHES; batch_run++) {
  struct dtfs_journal_rec **batch = (sbi->journal_big_ok && heap) ? heap : small_batch;
  unsigned int max_items = (sbi->journal_big_ok && heap) ?
                           DTFS_JOURNAL_BIG_ITEMS : DTFS_JOURNAL_MAX_ITEMS;
  struct dtfs_journal_rec *rec, *tmp, *jtmp;
  LIST_HEAD(stale);
  unsigned int n = 0, i, done = 0, dropped = 0;
  size_t stale_bytes = 0;
  u64 stale_max = 0;
  size_t total;
  struct dtfs_slot *slot;
  size_t len = 0;
  u64 last_seq = 0;
  bool retired = false;
  int ret;

  more = false;
  spin_lock(&sbi->journal_lock);
  total = DTFS_JOURNAL_HDR_BYTES;
  /* Strict prefix order: records are applied in append order, so a frame
   * never skips past an unbatched record. */
  list_for_each_entry_safe(rec, jtmp, &sbi->journal_queue, node) {
   /* H28: a record from an older claim epoch cannot be applied to the new
    * generation.  Retire it here -- the worker is the only place queue
    * entries are ever unlinked, so no in-flight sender can hold a dangling
    * pointer -- and advance the completion watermark past its seq (waiters
    * in dtfs_journal_sync must not hang on a dropped record). */
   if (READ_ONCE(rec->epoch) != READ_ONCE(sbi->claim_epoch)) {
    list_del(&rec->node);
    if (sbi->journal_queued)
     sbi->journal_queued--;
    list_add_tail(&rec->node, &stale);
    stale_bytes += DTFS_JOURNAL_REC_HDR + rec->body_len;
    if (rec->seq > stale_max)
     stale_max = rec->seq;
    dropped++;
    continue;
   }
   if (n == max_items ||
       total + DTFS_JOURNAL_REC_HDR + rec->body_len > DTFS_JOURNAL_MAX_BYTES)
    break;
   if (n > 0 && sbi->journal_inflight_seq &&
       batch[0]->seq == sbi->journal_inflight_seq &&
       n >= sbi->journal_inflight_count)
    break;
   batch[n++] = rec;
   total += DTFS_JOURNAL_REC_HDR + rec->body_len;
  }
  spin_unlock(&sbi->journal_lock);
  if (dropped) {
   u64 applied;

   sbi->journal_inflight_seq = 0;
   sbi->journal_inflight_count = 0;
   atomic64_sub(stale_bytes, &sbi->journal_bytes);
   atomic64_add(dropped, &sbi->ev_journal_epoch_drop);
   atomic64_add(dropped, &sbi->ev_journal_drop);
   applied = atomic64_read(&sbi->journal_applied);
   while (stale_max > applied &&
          atomic64_cmpxchg(&sbi->journal_applied, applied, stale_max) !=
           applied)
    applied = atomic64_read(&sbi->journal_applied);
   pr_info_ratelimited("dtfs: journal retired %u stale-epoch record(s)\n",
                       dropped);
   wake_up_all(&sbi->journal_progress);
   wake_up_all(&sbi->journal_space);
  }
  list_for_each_entry_safe(rec, jtmp, &stale, node) {
   list_del(&rec->node);
   if (rec->budget_charge)
    dtfs_unreserve(sbi, rec->budget_charge);
   kvfree(rec);
  }
  if (!n)
   break;
  {
   /* G11/H28: the frame generation is the epoch the records were appended
    * under, and its position in the stream is the first record's seq.  Both
    * travel on the wire (JOURNAL v2) so the server can reject a frame built
    * under a superseded claim before the records reach its namespace. */
   u64 frame_epoch = READ_ONCE(batch[0]->epoch);
   u64 base_seq = READ_ONCE(batch[0]->seq);
   unsigned int jattempt = 0;
   bool v2;

   /* Pin this in-flight batch width until it advances so a lost-reply retry
    * never grows past the server's journal_next_seq watermark. */
   sbi->journal_inflight_seq = base_seq;
   sbi->journal_inflight_count = n;
 journal_retry:
   slot = dtfs_begin(sbi->sb);
   if (IS_ERR(slot)) {
    ret = PTR_ERR(slot);
    if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) && ++jattempt < 3 &&
        !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting)) {
     atomic64_inc(&sbi->ev_reconnect_retries);
     goto journal_retry;
    }
    dtfs_journal_note_fail(sbi, ret);
    if (sbi->journal_wq && !READ_ONCE(sbi->stopping) &&
        READ_ONCE(sbi->journal_initialized))
     mod_delayed_work(sbi->journal_wq, &sbi->journal_work,
                      msecs_to_jiffies(100));
    kvfree(heap);
    return;
   }
   /* dtfs_begin() may have reconnected and re-claimed, moving the epoch
    * after the batch was built.  Then the records name the previous server
    * generation: retire them instead of sending -- the same decision the
    * frame fence would force server-side, made without a round trip (and,
    * unlike the server fence, also effective against pre-v2 servers). */
   if (READ_ONCE(sbi->claim_epoch) != frame_epoch) {
    dtfs_slot_put(sbi, slot);
    atomic64_add(n, &sbi->ev_journal_epoch_drop);
    atomic64_add(n, &sbi->ev_journal_drop);
    pr_info_ratelimited("dtfs: journal retired %u record(s) after claim epoch move during send\n",
                        n);
    done = n;
    last_seq = batch[n - 1]->seq;
    retired = true;
    goto release_done;
   }
   v2 = sbi->caps_done && (sbi->caps_granted & DTFS_CAP_JOURNAL_V2);
   {
    size_t at = DTFS_JOURNAL_HDR_BYTES;

    put_unaligned_be32(n, slot->buffer);
    for (i = 0; i < n; i++) {
     put_unaligned_be32(batch[i]->type, slot->buffer + at);
     put_unaligned_be32(batch[i]->body_len, slot->buffer + at + 4);
     memcpy(slot->buffer + at + DTFS_JOURNAL_REC_HDR, batch[i]->body,
            batch[i]->body_len);
     at += DTFS_JOURNAL_REC_HDR + batch[i]->body_len;
    }
    slot->replied = false;
    ret = dtfs_exchange(sbi, slot, DTFS_JOURNAL, 0,
                        v2 ? frame_epoch : 0, v2 ? base_seq : 0, 0,
                        v2 ? DTFS_JOURNAL_FLAG_HAS_SEQ : 0, at, &len);
   }
   if (ret && !slot->replied && dtfs_transport_retryable(ret) &&
       READ_ONCE(sbi->claim_epoch) == frame_epoch && ++jattempt < 3 &&
       !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting)) {
    dtfs_slot_put(sbi, slot);
    atomic64_inc(&sbi->ev_reconnect_retries);
    goto journal_retry;
   }
   if (ret == -ESTALE || (v2 && (ret == -EPROTO || ret == -EACCES))) {
    atomic64_add(n, &sbi->ev_journal_fenced);
    atomic64_add(n, &sbi->ev_journal_drop);
    if (ret != -EACCES)
     atomic64_add(n, &sbi->ev_journal_epoch_drop);
    pr_warn_ratelimited("dtfs: journal frame fenced (%d), retired %u record(s)\n",
                        ret, n);
    dtfs_slot_put(sbi, slot);
    done = n;
    last_seq = batch[n - 1]->seq;
    retired = true;
    goto release_done;
   } else if (ret && READ_ONCE(sbi->claim_epoch) != frame_epoch) {
    atomic64_add(n, &sbi->ev_journal_epoch_drop);
    atomic64_add(n, &sbi->ev_journal_drop);
    dtfs_slot_put(sbi, slot);
    done = n;
    last_seq = batch[n - 1]->seq;
    retired = true;
    goto release_done;
   }
  }
  if (!ret) {
   if (len < DTFS_JOURNAL_HDR_BYTES ||
       get_unaligned_be32(slot->buffer) != n) {
    ret = -EPROTO;
   } else {
    u32 rcount = get_unaligned_be32(slot->buffer);

    for (i = 0; i < rcount; i++) {
     s32 err = (s32)get_unaligned_be32(slot->buffer + DTFS_JOURNAL_HDR_BYTES + i * 4);

     if (err == -EBUSY)   /* transient (server metadata budget): retry */
      break;
     if (err) {
      const u8 *b = (const u8 *)batch[i]->body;

      atomic64_inc(&sbi->ev_journal_drop);
      if (err == -ESTALE)
       atomic64_inc(&sbi->ev_journal_conflict);
      batch[i]->drop_err = err;
      if (batch[i]->type == DTFS_J_CREATE && batch[i]->body_len >= 36 &&
          batch[i]->body_len <= 36 + NAME_MAX)
       pr_warn_ratelimited("dtfs: journal drop create err=%d dir=%llu ino=%llu name=%.*s\n",
                           err,
                           (unsigned long long)get_unaligned_be64(b),
                           (unsigned long long)get_unaligned_be64(b + 8),
                           (int)get_unaligned_be32(b + 32), b + 36);
      else if (batch[i]->type == DTFS_J_RENAME && batch[i]->body_len >= 44 &&
               batch[i]->body_len <= 44 + 2 * NAME_MAX)
       pr_warn_ratelimited("dtfs: journal drop rename err=%d od=%llu nd=%llu oi=%llu ni=%llu on=%.*s nn=%.*s\n",
                           err,
                           (unsigned long long)get_unaligned_be64(b),
                           (unsigned long long)get_unaligned_be64(b + 8),
                           (unsigned long long)get_unaligned_be64(b + 16),
                           (unsigned long long)get_unaligned_be64(b + 24),
                           (int)get_unaligned_be32(b + 36), b + 44,
                           (int)get_unaligned_be32(b + 40),
                           b + 44 + get_unaligned_be32(b + 36));
      else
       pr_warn_ratelimited("dtfs: journal drop rec type=%u err=%d\n",
                           batch[i]->type, err);
     }
     done++;
    }
    if (done)
     last_seq = batch[done - 1]->seq;
   }
  } else if (ret == -EINVAL && n > DTFS_JOURNAL_MAX_ITEMS &&
             sbi->journal_big_ok) {
   sbi->journal_big_ok = false;
   sbi->journal_inflight_seq = 0;
   sbi->journal_inflight_count = 0;
   dtfs_slot_put(sbi, slot);
   pr_warn_ratelimited("dtfs: journal big frame refused, falling back to %u records/frame\n",
                       DTFS_JOURNAL_MAX_ITEMS);
   more = true;
   break;
  } else if (ret == -EINVAL) {
   for (i = 0; i < n; i++)
    pr_warn_ratelimited("dtfs: journal frame EINVAL rec type=%u blen=%u (dropped)\n",
                        batch[i]->type, batch[i]->body_len);
   atomic64_add(n, &sbi->ev_journal_drop);
   done = n;
   last_seq = batch[n - 1]->seq;
  } else if (ret && !slot->replied) {
   dtfs_journal_note_fail(sbi, ret);
  }
  dtfs_slot_put(sbi, slot);
 release_done:
  {
   size_t freed = 0;
   LIST_HEAD(gone);

   spin_lock(&sbi->journal_lock);
   i = 0;
   list_for_each_entry_safe(rec, tmp, &sbi->journal_queue, node) {
    if (i++ == done)
     break;
    list_del(&rec->node);
    if (sbi->journal_queued)
     sbi->journal_queued--;
    freed += DTFS_JOURNAL_REC_HDR + rec->body_len;
    list_add_tail(&rec->node, &gone);
   }
   more = !list_empty(&sbi->journal_queue);
   spin_unlock(&sbi->journal_lock);
   if (freed)
    atomic64_sub(freed, &sbi->journal_bytes);
   /* kvfree may vfree (sleeps): never under journal_lock. */
   list_for_each_entry_safe(rec, tmp, &gone, node) {
    list_del(&rec->node);
    if (rec->drop_err) {
     const u8 *b = (const u8 *)rec->body;
     u64 ino1 = rec->body_len >= 8 ? get_unaligned_be64(b) : 0;
     u64 ino2 = rec->body_len >= 16 ? get_unaligned_be64(b + 8) : 0;
     struct inode *i1 = ino1 ? ilookup(sbi->sb, (unsigned long)ino1) : NULL;
     struct inode *i2 = (ino2 && ino2 != ino1) ?
                        ilookup(sbi->sb, (unsigned long)ino2) : NULL;

     if (i1) {
      struct dtfs_inode *di1 = DTFS_I(i1);

      WRITE_ONCE(di1->stale, true);
      WRITE_ONCE(di1->async_err, rec->drop_err);
      mapping_set_error(i1->i_mapping, rec->drop_err);
      if (S_ISDIR(i1->i_mode)) {
       mutex_lock(&di1->dir_snap_lock);
       WRITE_ONCE(di1->dir_snapped, false);
       mutex_unlock(&di1->dir_snap_lock);
      }
      iput(i1);
     }
     if (i2) {
      struct dtfs_inode *di2 = DTFS_I(i2);

      WRITE_ONCE(di2->stale, true);
      WRITE_ONCE(di2->async_err, rec->drop_err);
      mapping_set_error(i2->i_mapping, rec->drop_err);
      if (S_ISDIR(i2->i_mode)) {
       mutex_lock(&di2->dir_snap_lock);
       WRITE_ONCE(di2->dir_snapped, false);
       mutex_unlock(&di2->dir_snap_lock);
      }
      if (rec->type == DTFS_J_CREATE) {
       clear_nlink(i2);
       d_prune_aliases(i2);
      }
      iput(i2);
     }
    }
    if (rec->budget_charge)
     dtfs_unreserve(sbi, rec->budget_charge);
    kvfree(rec);
   }
  }
  if (done) {
   sbi->journal_inflight_seq = 0;
   sbi->journal_inflight_count = 0;
   dtfs_journal_note_ok(sbi);
   atomic64_set(&sbi->journal_applied, last_seq);
   if ((s64)last_seq >= atomic64_read(&sbi->journal_enq))
    WRITE_ONCE(sbi->unlink_pending_since, 0);
   atomic64_inc(&sbi->ev_journal_frames);
   /* Retired records advanced the watermark but were never applied. */
   if (!retired)
    atomic64_add(done, &sbi->ev_journal_items);
   wake_up_all(&sbi->journal_progress);
   wake_up_all(&sbi->journal_space);
  }
  if (done < n) {
   if (sbi->journal_wq && !READ_ONCE(sbi->stopping) &&
       READ_ONCE(sbi->journal_initialized))
    mod_delayed_work(sbi->journal_wq, &sbi->journal_work,
                     msecs_to_jiffies(100));
   kvfree(heap);
   return;
  }
  if (!more || READ_ONCE(sbi->stopping) || !READ_ONCE(sbi->journal_initialized))
   break;
  cond_resched();
 }
 if (more && sbi->journal_wq && !READ_ONCE(sbi->stopping) &&
     READ_ONCE(sbi->journal_initialized))
  mod_delayed_work(sbi->journal_wq, &sbi->journal_work, 0);
 kvfree(heap);
}

/* ---- ino lease ---- */
static void dtfs_ino_lease_invalidate(struct dtfs_sb *sbi, u64 collided_ino)
{
 mutex_lock(&sbi->ino_lease_lock);
 dtfs_note_ino_seen(sbi, collided_ino);
 atomic64_set(&sbi->ino_end, 0);
 sbi->ino_lease_epoch = 0;
 mutex_unlock(&sbi->ino_lease_lock);
}

static int dtfs_ino_alloc(struct dtfs_sb *sbi, u64 *ino)
{
 struct dtfs_ino_lease lease;
 size_t len = 0;
 int ret = 0;
 u64 cur_epoch = READ_ONCE(sbi->claim_epoch);

 mutex_lock(&sbi->ino_lease_lock);
 if (sbi->ino_lease_epoch != cur_epoch ||
     atomic64_read(&sbi->ino_next) >= atomic64_read(&sbi->ino_end)) {
  u64 min_base = max_t(u64,
                       (u64)max_t(s64, atomic64_read(&sbi->ino_high_water), 0),
                       (u64)max_t(s64, atomic64_read(&sbi->ino_end), 0));
  u64 base;
  u32 count;

  /* Send our observed inode high-water floor in r.ino (backward-compatible
   * with older servers that ignore r.ino): after an unclean server restart
   * whose checkpoint rewound tree.next_ino, the server advances past every
   * inode still resident in this client's icache. */
  ret = dtfs_rpc(sbi->sb, DTFS_INO_LEASE, min_base, 0, 0, 0, 0, NULL, 0,
                 &lease, sizeof(lease), &len);
  if (!ret && len != sizeof(lease))
   ret = -EPROTO;
  if (!ret && !be32_to_cpu(lease.count))
   ret = -EPROTO;
  if (ret) {
   mutex_unlock(&sbi->ino_lease_lock);
   return ret;
  }
  base = be64_to_cpu(lease.base);
  count = be32_to_cpu(lease.count);
  sbi->ino_lease_epoch = READ_ONCE(sbi->claim_epoch);
  atomic64_set(&sbi->ino_next, (s64)base);
  atomic64_set(&sbi->ino_end, (s64)(base + count));
  if (count)
   dtfs_note_ino_seen(sbi, base + count - 1);
  atomic64_inc(&sbi->ev_ino_leases);
 }
 *ino = (u64)atomic64_fetch_add(1, &sbi->ino_next);
 dtfs_note_ino_seen(sbi, *ino);
 mutex_unlock(&sbi->ino_lease_lock);
 return ret;
}

/* ---- directory snapshot ---- */
/* B14: name index for large directories.  dtfs_dir_find_locked() runs on
 * every create/link/unlink/lookup of a local-first mount; with a plain list
 * walk a million-entry directory costs ~n^2 comparisons (~1e12), which no
 * gate bound can absorb.  The index is built lazily once the directory
 * passes DTFS_DIR_HASH_MIN entries and doubles up to DTFS_DIR_HASH_MAX_BITS.
 * Every mutator holds di->dir_snap_lock. */
#define DTFS_DIR_HASH_MIN 256U
#define DTFS_DIR_HASH_MAX_BITS 20U

static u32 dtfs_dir_hash_of(struct dtfs_inode *di, const char *name, u32 len)
{
 return full_name_hash(NULL, name, len) & di->dir_hash_mask;
}

/* Rebuild the index with @buckets (power of two); the caller holds
 * dir_snap_lock.  On allocation failure the previous index (if any) stays
 * authoritative and the caller inserts by hand. */
static bool dtfs_dir_hash_rebuild(struct dtfs_inode *di, unsigned int buckets)
{
 struct hlist_head *table;
 struct dtfs_dir_ent *ent;

 table = kvcalloc(buckets, sizeof(*table), GFP_NOFS | __GFP_NOWARN);
 if (!table)
  return false;
 kvfree(di->dir_hash);
 di->dir_hash = table;
 di->dir_hash_mask = buckets - 1;
 list_for_each_entry(ent, &di->dir_entries, node)
  hlist_add_head(&ent->hnode,
                 &table[dtfs_dir_hash_of(di, ent->name, ent->len)]);
 return true;
}

static struct dtfs_dir_ent *dtfs_dir_find_locked(struct dtfs_inode *di,
                                                 const char *name, u32 len)
{
 struct dtfs_dir_ent *ent;

 if (di->dir_hash) {
  hlist_for_each_entry(ent, &di->dir_hash[dtfs_dir_hash_of(di, name, len)],
                       hnode) {
   if (ent->len == len && !memcmp(ent->name, name, len))
    return ent;
  }
  return NULL;
 }
 list_for_each_entry(ent, &di->dir_entries, node) {
  if (ent->len == len && !memcmp(ent->name, name, len))
   return ent;
 }
 return NULL;
}

static struct dtfs_dir_ent *dtfs_dir_add_locked(struct dtfs_sb *sbi,
                                                struct dtfs_inode *di,
                                                const char *name, u32 len,
                                                u64 ino,
                                                const struct dtfs_stat *stat)
{
 struct dtfs_dir_ent *ent;

 ent = kmalloc(sizeof(*ent) + len + 1, GFP_NOFS | __GFP_NOWARN);
 if (!ent)
  return NULL;
 ent->ino = ino;
 ent->len = len;
 ent->create_seq = 0;   /* slab garbage would make meta_gate wait forever */
 ent->cookie = (u64)atomic64_inc_return(&sbi->dir_cookie) + 2;
 if (stat)
  ent->stat = *stat;
 else
  memset(&ent->stat, 0, sizeof(ent->stat));
 memcpy(ent->name, name, len);
 ent->name[len] = 0;
 INIT_HLIST_NODE(&ent->hnode);
 list_add_tail(&ent->node, &di->dir_entries);
 di->n_dir_entries++;
 /* A tail append can sit beyond a stored end-of-list cursor; bump the
  * generation so iterate() falls back to the head scan and sees it. */
 di->dir_gen++;
 if (di->dir_hash) {
  unsigned int buckets = di->dir_hash_mask + 1;
  bool rebuilt = false;

  if (di->n_dir_entries > buckets * 2 &&
      buckets < (1U << DTFS_DIR_HASH_MAX_BITS))
   rebuilt = dtfs_dir_hash_rebuild(di, buckets * 2);
  if (!rebuilt)
   hlist_add_head(&ent->hnode,
                  &di->dir_hash[dtfs_dir_hash_of(di, ent->name, ent->len)]);
 } else if (di->n_dir_entries >= DTFS_DIR_HASH_MIN) {
  dtfs_dir_hash_rebuild(di, DTFS_DIR_HASH_MIN);
 }
 return ent;
}

static void dtfs_dir_remove_locked(struct dtfs_inode *di, struct dtfs_dir_ent *ent)
{
 if (di->dir_hash)
  hlist_del_init(&ent->hnode);
 list_del(&ent->node);
 di->n_dir_entries--;
 /* The removed node may be a cursor's resume successor: invalidate. */
 di->dir_gen++;
 kfree(ent);
}

/* Build the authoritative entry list for a directory: sync the journal first
 * (the server must include our local changes), then page through
 * READDIR_COOKIE assigning client-side cookies. */
/* G11 W1: on a shared (non-exclusive) mount the directory snapshot is a
 * point-in-time view: another writer can add or remove entries after it was
 * built, so it is trusted only within a short TTL (I-8; the exclusive
 * single-writer mount keeps its snapshot until an explicit invalidation).
 * Expiry only forces a rebuild from the server; it never fabricates
 * negative results. */
#define DTFS_COMPAT_DIR_SNAP_TTL_MS 2000U
static bool dtfs_dir_snap_fresh(struct dtfs_sb *sbi, struct dtfs_inode *di,
                                bool exclusive)
{
 if (!READ_ONCE(di->dir_snapped))
  return false;
 if (READ_ONCE(di->dir_snap_epoch) != READ_ONCE(sbi->claim_epoch))
  return false;
 if (READ_ONCE(sbi->coherence_shared))
  return false;
 if (exclusive)
  return true;
 return time_before(jiffies, READ_ONCE(di->dir_snap_jiffies) +
                             msecs_to_jiffies(DTFS_COMPAT_DIR_SNAP_TTL_MS));
}

static int dtfs_dir_ensure_snapshot(struct inode *dir)
{
 struct dtfs_inode *di = DTFS_I(dir);
 struct dtfs_sb *sbi = DTFS_SB(dir->i_sb);
 bool exclusive = dtfs_is_single_writer(sbi);
 int ret;

 if (dtfs_dir_snap_fresh(sbi, di, exclusive))
  return 0;
 mutex_lock(&di->dir_snap_lock);
 if (dtfs_dir_snap_fresh(sbi, di, exclusive)) {
  mutex_unlock(&di->dir_snap_lock);
  return 0;
 }
 if (!dtfs_dir_snap_fresh(sbi, di, exclusive)) {
  /* Drop any expired, stale-epoch, or partial view before rebuilding. */
  struct dtfs_dir_ent *ent, *tmp;

  list_for_each_entry_safe(ent, tmp, &di->dir_entries, node)
   dtfs_dir_remove_locked(di, ent);
  di->n_dir_entries = 0;
  WRITE_ONCE(di->dir_snapped, false);
 }
 /* The snapshot is a rebuild from the server, so every journaled change
  * must be applied first or the rebuilt listing silently loses locally
  * created entries (seen after drop_caches evicted a directory inode).
  * journal_sync returns at once when the queue is caught up, which is the
  * steady state for a first touch of a new directory in a build. */
 ret = dtfs_journal_sync(sbi);
 if (ret) {
  mutex_unlock(&di->dir_snap_lock);
  return ret;
 }
 {
  u64 cookie = 0;
  unsigned int max_attempts = max_t(unsigned int, 4U, sbi->slots_count + 2U);

  for (;;) {
   struct dtfs_slot *slot;
   unsigned long deadline = jiffies + DTFS_TIMEOUT;
   unsigned int attempt = 0;
   size_t len = 0;
   u32 count, i, at;

   for (;;) {
    slot = dtfs_begin_op(dir->i_sb, DTFS_READDIR_COOKIE, deadline);
    if (IS_ERR(slot)) {
     ret = PTR_ERR(slot);
     if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
         ++attempt < max_attempts && time_before(jiffies, deadline)) {
      atomic64_inc(&sbi->ev_reconnect_retries);
      continue;
     }
     break;
    }
    ret = dtfs_exchange(sbi, slot, DTFS_READDIR_COOKIE, dir->i_ino, 0,
                        cookie, DTFS_MAX_PAYLOAD, 0, 0, &len);
    if (!ret && len < 4)
     ret = -EPROTO;
    if (!ret)
     break;
    dtfs_slot_put(sbi, slot);
    slot = NULL;
    if (dtfs_transport_retryable(ret) && ++attempt < max_attempts &&
        time_before(jiffies, deadline)) {
     atomic64_inc(&sbi->ev_reconnect_retries);
     continue;
    }
    break;
   }
   if (ret || !slot)
    break;
   count = get_unaligned_be32(slot->buffer);
   at = 4;
   for (i = 0; i < count; i++) {
    u32 namelen;
    struct dtfs_stat stat;

    if (len - at < 4 + sizeof(stat) + 8) {
     ret = -EPROTO;
     break;
    }
    namelen = get_unaligned_be32(slot->buffer + at);
    at += 4;
    memcpy(&stat, slot->buffer + at, sizeof(stat));
    at += sizeof(stat);
    cookie = get_unaligned_be64(slot->buffer + at);
    at += 8;
    if (!namelen || namelen > NAME_MAX || namelen > len - at) {
     ret = -EPROTO;
     break;
    }
    if (!dtfs_dir_find_locked(di, slot->buffer + at, namelen))
     dtfs_dir_add_locked(sbi, di, slot->buffer + at, namelen,
                         be64_to_cpu(stat.ino), &stat);
    at += namelen;
   }
   dtfs_slot_put(sbi, slot);
   if (ret)
    break;
   if (!count)
    break;
  }
 }
 if (!ret) {
  WRITE_ONCE(di->dir_snap_epoch, READ_ONCE(sbi->claim_epoch));
  WRITE_ONCE(di->dir_snap_jiffies, jiffies);
  /* Publish epoch/jiffies before dir_snapped=true for lock-free freshness reads. */
  smp_wmb();
  WRITE_ONCE(di->dir_snapped, true);
  atomic64_inc(&sbi->ev_snapshots);
 }
 mutex_unlock(&di->dir_snap_lock);
 return ret;
}


static struct dentry *dtfs_lookup_local(struct inode *dir, struct dentry *dentry)
{
 struct dtfs_inode *di = DTFS_I(dir);
 struct dtfs_stat stat;
 struct dtfs_dir_ent *ent;
 struct inode *inode;
 struct dentry *alias;
 u64 cseq = 0;
 int ret;

 ret = dtfs_dir_ensure_snapshot(dir);
 if (ret)
  return ERR_PTR(ret);
 atomic64_inc(&DTFS_SB(dir->i_sb)->ev_local_lookup_hits);
 mutex_lock(&di->dir_snap_lock);
 ent = dtfs_dir_find_locked(di, dentry->d_name.name, dentry->d_name.len);
 if (ent) {
  stat = ent->stat;
  cseq = ent->create_seq;
 }
 mutex_unlock(&di->dir_snap_lock);
 if (!ent) {
  dentry->d_time = jiffies;
  d_add(dentry, NULL);
  return NULL;
 }
 {
  u64 ino = be64_to_cpu(stat.ino);

  /* The entry snapshot carries the stat from creation time; when the inode
   * is no longer in the client cache (drop_caches, memory pressure) that
   * stat is stale (scoreboard: size 0 after a 4MiB build artifact, and the
   * read then failed).  Live inode first, then the server -- the journal is
   * drained so a locally created ino is guaranteed to exist there. */
  inode = ilookup(dir->i_sb, ino);
  if (!inode) {
   /* GETATTR replies with stat + be64 blocks (see dtfs_refresh). */
   u8 response[sizeof(struct dtfs_stat) + sizeof(__be64)];
   struct dtfs_stat *fresh = (struct dtfs_stat *)response;
   size_t flen = 0;
   u64 pending_size = 0, pending_flags = 0;
   int fret;

   if (READ_ONCE(dtfs_param_test_lookup_local_err)) {
    /* H3 gate injection: behave exactly like a failed refresh RPC. */
    fret = -(int)READ_ONCE(dtfs_param_test_lookup_local_err);
   } else {
    struct dtfs_sb *lsbi = DTFS_SB(dir->i_sb);
    bool is_reg = be32_to_cpu(stat.kind) == 1;
    s64 applied = atomic64_read(&lsbi->journal_applied);

    /* Ensure any queued J_CREATE / J_SETATTR (including flushed mtime) has
     * landed server-side before querying pending_size / DTFS_GETATTR. */
    if (applied < atomic64_read(&lsbi->journal_setattr_seq) ||
        (cseq && applied < (s64)cseq))
     dtfs_journal_sync(lsbi);
    /* v0.2 split data-plane: query dtfs-clientd's uncommitted max_size BEFORE
     * DTFS_GETATTR so cold inode re-instantiation after icache eviction never
     * caches a stale pre-commit size=0 from dtfs-server. */
    if (is_reg && lsbi->has_data_channel)
     fret = dtfs_data_pending_size(lsbi, ino, &pending_size, &pending_flags);
    else
     fret = 0;
    if (!fret) {
     fret = dtfs_rpc(dir->i_sb, DTFS_GETATTR, ino, 0, 0, 0, 1, NULL, 0,
                     response, sizeof(response), &flen);
     if (fret == -ENOENT) {
      dtfs_journal_sync(lsbi);
      flen = 0;
      fret = dtfs_rpc(dir->i_sb, DTFS_GETATTR, ino, 0, 0, 0, 1, NULL, 0,
                      response, sizeof(response), &flen);
     }
    }
   }
   if (fret) {
    /* H3 (static audit 2026-11-18): a transient GETATTR failure must reach
     * the caller instead of being swallowed.  The entry snapshot carries the
     * stat from creation time -- for a regular file always size 0 -- so
     * instantiating from it would serve a 0-byte view (SIGBUS on mmap,
     * O_APPEND overwriting server content).  Retryable errnos (-EAGAIN from
     * slot contention, -ESTALE, -ETIMEDOUT, -ECONNRESET, -ESHUTDOWN) are
     * returned as-is so the VFS retry machinery decides. */
    atomic64_inc(&DTFS_SB(dir->i_sb)->ev_lookup_refresh_err);
    return ERR_PTR(fret);
   }
   if (flen != sizeof(response) || be64_to_cpu(fresh->ino) != ino)
    return ERR_PTR(-EPROTO);
   if (be32_to_cpu(fresh->kind) == 1 &&
       pending_size > be64_to_cpu(fresh->size))
    fresh->size = cpu_to_be64(pending_size);
   stat = *fresh;
   inode = dtfs_iget_pending(dir->i_sb, &stat, pending_size > 0);
   if (IS_ERR(inode))
    return ERR_CAST(inode);
  }
 }
 /* A re-instantiated local inode keeps its journal dependency: data RPCs
  * and directory snapshots must still wait for its CREATE to be applied. */
 if (cseq)
  DTFS_I(inode)->create_seq = cseq;
 dentry->d_time = jiffies;
 alias = d_splice_alias(inode, dentry);
 return alias;
}

/* Shared body for locally-created entries (regular/dir/fifo/sock/chr/blk and
 * symlinks).  The record is journaled before the local state becomes
 * visible; the inode remembers its CREATE sequence so data RPCs can wait
 * for the server to materialize the ino. */
static int dtfs_local_new(struct inode *dir, struct dentry *dentry,
                          umode_t mode, u32 kind, u32 rdev,
                          const char *target, u32 tlen)
{
 struct dtfs_sb *sbi = DTFS_SB(dir->i_sb);
 struct dtfs_inode *ddi = DTFS_I(dir);
 struct dtfs_stat stat;
 struct inode *inode;
 struct dtfs_inode *di;
 u8 *body;
 u32 namelen = dentry->d_name.len;
 u32 uid = from_kuid(&init_user_ns, current_fsuid());
 u32 gid = from_kgid(&init_user_ns, current_fsgid());
 u32 hdr, blen;
 u64 ino = 0, seq;
 int ret;

 ret = dtfs_dir_ensure_snapshot(dir);
 if (ret)
  return ret;
 mutex_lock(&ddi->dir_snap_lock);
 if (dtfs_dir_find_locked(ddi, dentry->d_name.name, namelen)) {
  mutex_unlock(&ddi->dir_snap_lock);
  return -EEXIST;
 }
 mutex_unlock(&ddi->dir_snap_lock);
 body = kvmalloc((kind == 3 ? 40U : 36U) + namelen + (kind == 3 ? tlen : 0U),
                 GFP_NOFS | __GFP_NOWARN);
 if (!body)
  return -ENOMEM;
 memset(&stat, 0, sizeof(stat));
 {
  struct timespec64 now;
  u64 ns;

  ktime_get_real_ts64(&now);
  ns = timespec64_to_ns(&now);
  stat.size = cpu_to_be64(kind == 3 ? tlen : 0);
  stat.atime_ns = cpu_to_be64(ns);
  stat.mtime_ns = cpu_to_be64(ns);
  stat.ctime_ns = cpu_to_be64(ns);
  stat.mode = cpu_to_be32((u32)mode);
  stat.uid = cpu_to_be32(uid);
  stat.gid = cpu_to_be32(gid);
  stat.nlink = cpu_to_be32(kind == 2 ? 2 : 1);
  stat.kind = cpu_to_be32(kind);
 }
 /* Allocate a genuinely I_NEW inode BEFORE appending J_CREATE/J_SYMLINK so
  * neither -ENOMEM nor a post-crash icache ino collision can orphan a server
  * entry, alias an existing cached inode, or return -ESTALE to userspace. */
 {
  unsigned int attempt;

  inode = ERR_PTR(-ESTALE);
  for (attempt = 0; attempt < 4; attempt++) {
   ret = dtfs_ino_alloc(sbi, &ino);
   if (ret) {
    kvfree(body);
    return ret;
   }
   stat.ino = cpu_to_be64(ino);
   inode = dtfs_iget_new(dir->i_sb, &stat);
   if (!IS_ERR(inode))
    break;
   if (PTR_ERR(inode) != -EAGAIN) {
    kvfree(body);
    return PTR_ERR(inode);
   }
   atomic64_inc(&sbi->ev_ino_collisions);
   dtfs_ino_lease_invalidate(sbi, ino);
  }
  if (IS_ERR(inode)) {
   kvfree(body);
   return PTR_ERR(inode);
  }
 }
 if (kind == 3) {
  hdr = 40;
  put_unaligned_be64(dir->i_ino, body);
  put_unaligned_be64(ino, body + 8);
  put_unaligned_be32(mode, body + 16);
  put_unaligned_be32(uid, body + 20);
  put_unaligned_be32(gid, body + 24);
  put_unaligned_be32(rdev, body + 28);
  put_unaligned_be32(namelen, body + 32);
  put_unaligned_be32(tlen, body + 36);
  memcpy(body + hdr, dentry->d_name.name, namelen);
  memcpy(body + hdr + namelen, target, tlen);
  blen = hdr + namelen + tlen;
  ret = dtfs_journal_append(sbi, DTFS_J_SYMLINK, body, blen, &seq);
 } else {
  hdr = 36;
  put_unaligned_be64(dir->i_ino, body);
  put_unaligned_be64(ino, body + 8);
  put_unaligned_be32(mode, body + 16);
  put_unaligned_be32(uid, body + 20);
  put_unaligned_be32(gid, body + 24);
  put_unaligned_be32(rdev, body + 28);
  put_unaligned_be32(namelen, body + 32);
  memcpy(body + hdr, dentry->d_name.name, namelen);
  blen = hdr + namelen;
  ret = dtfs_journal_append(sbi, DTFS_J_CREATE, body, blen, &seq);
 }
 kvfree(body);
 if (ret) {
  clear_nlink(inode);
  iput(inode);
  return ret;
 }
 atomic64_inc(&sbi->ev_local_creates);
 di = DTFS_I(inode);
 di->create_seq = seq;
 di->ino_local = true;
 /* B01 sparse-hole: this client created the inode empty; the written-extent
  * map is the complete data description from here on. */
 di->ext_authoritative = true;
 if (kind == 1)
  atomic_set(&di->fresh_write_pending, 1);
 if (kind == 2) {
  /* A locally created directory starts empty on the server; mark its
   * snapshot authoritative immediately so child lookups/creates never
   * force a synchronous journal_sync + READDIR_COOKIE round trip. */
  WRITE_ONCE(di->dir_snap_epoch, READ_ONCE(sbi->claim_epoch));
  WRITE_ONCE(di->dir_snap_jiffies, jiffies);
  /* Publish epoch/jiffies before dir_snapped=true for lock-free freshness reads. */
  smp_wmb();
  WRITE_ONCE(di->dir_snapped, true);
 }
 if (kind == 3) {
  di->local_target = kmalloc(tlen + 1, GFP_NOFS);
  if (di->local_target) {
   memcpy(di->local_target, target, tlen);
   di->local_target[tlen] = 0;
   di->local_target_len = tlen;
  }
 }
 mutex_lock(&ddi->dir_snap_lock);
 {
  struct dtfs_dir_ent *nent =
   dtfs_dir_add_locked(sbi, ddi, dentry->d_name.name, namelen, ino, &stat);

  if (nent)
   nent->create_seq = seq;
 }
 mutex_unlock(&ddi->dir_snap_lock);
 dentry->d_time = jiffies;
 d_instantiate(dentry, inode);
 if (dtfs_local_dir_fastpath(sbi))
  dtfs_touch_dir_local(dir, kind == 2, false);
 else
  dtfs_refresh(dir);
 return 0;
}

static int dtfs_local_unlink(struct inode *dir, struct dentry *dentry, bool rmdir)
{
 struct dtfs_sb *sbi = DTFS_SB(dir->i_sb);
 struct dtfs_inode *ddi = DTFS_I(dir);
 struct dtfs_dir_ent *ent;
 u8 body[24 + NAME_MAX];
 u32 namelen = dentry->d_name.len;
 u64 seq;
 int ret;

 ret = dtfs_dir_ensure_snapshot(dir);
 if (ret)
  return ret;
 mutex_lock(&ddi->dir_snap_lock);
 ent = dtfs_dir_find_locked(ddi, dentry->d_name.name, namelen);
 mutex_unlock(&ddi->dir_snap_lock);
 if (!ent)
  return -ENOENT;
 if (rmdir) {
  struct inode *child = d_inode(dentry);

  if (child) {
   ret = dtfs_dir_ensure_snapshot(child);
   if (ret)
    return ret;
   if (DTFS_I(child)->n_dir_entries)
    return -ENOTEMPTY;
  }
 } else {
  struct inode *child = d_inode(dentry);

  /* K-P1-5: pin an open unlinked regular file BEFORE appending J_UNLINK so
   * the server cannot reap the inode ahead of DTFS_OPEN(pin). */
  if (child && S_ISREG(child->i_mode) && child->i_nlink <= 1 &&
      atomic_read(&DTFS_I(child)->open_refs) > 0) {
   u64 cseq = READ_ONCE(DTFS_I(child)->create_seq);

   if ((!cseq || atomic64_read(&sbi->journal_applied) >= (s64)cseq ||
        (!dtfs_cache_first(sbi) && !dtfs_meta_gate(child))) &&
       !dtfs_stage_stall_demote(sbi))
    dtfs_pin_inode(child);
  }
 }
 put_unaligned_be64(dir->i_ino, body);
 put_unaligned_be64(d_inode(dentry) ? d_inode(dentry)->i_ino : 0, body + 8);
 put_unaligned_be32(rmdir ? 1 : 0, body + 16);
 put_unaligned_be32(namelen, body + 20);
 memcpy(body + 24, dentry->d_name.name, namelen);
 /* Clear stale unlink_pending_since when every previously queued record has
  * already drained, so a warm unlink followed by an idle gap never trips an
  * expired defer timer on the first unlink inside a freeze window (A02). */
 if (atomic64_read(&sbi->journal_applied) >= atomic64_read(&sbi->journal_enq))
  WRITE_ONCE(sbi->unlink_pending_since, 0);
 ret = dtfs_journal_append(sbi, DTFS_J_UNLINK, body, 24 + namelen, &seq);
 if (ret)
  return ret;
 if (!READ_ONCE(dtfs_unlink_defer)) {
  (void)dtfs_journal_sync(sbi);
 } else {
  unsigned long now = jiffies;

  if (!READ_ONCE(sbi->unlink_pending_since))
   WRITE_ONCE(sbi->unlink_pending_since, now);
  else if (!dtfs_cache_first(sbi) &&
           time_after_eq(now, READ_ONCE(sbi->unlink_pending_since) +
              msecs_to_jiffies(clamp_t(uint,
               READ_ONCE(dtfs_unlink_defer_max_ms), 0U, 600000U)))) {
   (void)dtfs_journal_sync(sbi);
   WRITE_ONCE(sbi->unlink_pending_since, 0);
  }
  if (atomic64_read(&sbi->journal_applied) >= seq)
   WRITE_ONCE(sbi->unlink_pending_since, 0);
 }
 /* J_UNLINK is already committed to the journal and will drain on retry;
  * remove the local dir entry and return 0 even if the optional sync wait hit
  * a transient error, so VFS dcache and dir_entries never desynchronize into
  * phantom EEXIST on a subsequent create. */
 mutex_lock(&ddi->dir_snap_lock);
 ent = dtfs_dir_find_locked(ddi, dentry->d_name.name, namelen);
 if (ent)
  dtfs_dir_remove_locked(ddi, ent);
 mutex_unlock(&ddi->dir_snap_lock);
 return 0;
}

static void dtfs_lock_two_dirs(struct inode *a, struct inode *b)
{
 if (a == b) {
  mutex_lock(&DTFS_I(a)->dir_snap_lock);
  return;
 }
 if (a->i_ino < b->i_ino) {
  mutex_lock(&DTFS_I(a)->dir_snap_lock);
  mutex_lock(&DTFS_I(b)->dir_snap_lock);
 } else {
  mutex_lock(&DTFS_I(b)->dir_snap_lock);
  mutex_lock(&DTFS_I(a)->dir_snap_lock);
 }
}

static void dtfs_unlock_two_dirs(struct inode *a, struct inode *b)
{
 if (a == b) {
  mutex_unlock(&DTFS_I(a)->dir_snap_lock);
  return;
 }
 mutex_unlock(&DTFS_I(a)->dir_snap_lock);
 mutex_unlock(&DTFS_I(b)->dir_snap_lock);
}

static int dtfs_local_rename(struct inode *old_dir, struct dentry *old,
                             struct inode *new_dir, struct dentry *new,
                             unsigned int flags)
{
 struct dtfs_sb *sbi = DTFS_SB(old_dir->i_sb);
 struct dtfs_inode *odi = DTFS_I(old_dir), *ndi = DTFS_I(new_dir);
 struct dtfs_dir_ent *oent, *nent;
 struct dtfs_stat stat;
 u8 body[44 + NAME_MAX * 2];
 u32 olen = old->d_name.len, nlen = new->d_name.len;
 u64 seq, wono = 0, wseq = 0;
 u32 hdr = 44;
 int ret;

 ret = dtfs_dir_ensure_snapshot(old_dir);
 if (ret)
  return ret;
 ret = dtfs_dir_ensure_snapshot(new_dir);
 if (ret)
  return ret;
 /* RENAME_WHITEOUT of a directory is what overlayfs (redirect_dir) issues
  * after copying a lower dir up: the source name must become a char 0:0
  * whiteout exactly like the server rename path already does.  This used to
  * be rejected with EINVAL (the B03 redirect_dir regression); the whiteout
  * entry below is inode-kind independent, so only the cycle check remains. */
 if (d_inode(old) && S_ISDIR(d_inode(old)->i_mode) &&
     is_subdir(new->d_parent, old))
  return -EINVAL;
 /* Type and emptiness of an existing target are the filesystem's contract
  * (the server path enforced both): always-local renaming must not orphan
  * a non-empty directory. */
 if (!(flags & RENAME_EXCHANGE) && d_inode(old) && d_inode(new) &&
     d_inode(new) != d_inode(old)) {
  if (S_ISDIR(d_inode(old)->i_mode)) {
   if (!S_ISDIR(d_inode(new)->i_mode))
    return -ENOTDIR;
   ret = dtfs_dir_ensure_snapshot(d_inode(new));
   if (ret)
    return ret;
   if (DTFS_I(d_inode(new))->n_dir_entries)
    return -ENOTEMPTY;
  } else if (S_ISDIR(d_inode(new)->i_mode)) {
   return -EISDIR;
  }
 }
 /* Pre-validate source/target entries under dir_snap_lock BEFORE appending
  * J_RENAME so a rejected rename never leaks into the server journal. */
 dtfs_lock_two_dirs(old_dir, new_dir);
 oent = dtfs_dir_find_locked(odi, old->d_name.name, olen);
 nent = dtfs_dir_find_locked(ndi, new->d_name.name, nlen);
 if (!oent) {
  dtfs_unlock_two_dirs(old_dir, new_dir);
  return -ENOENT;
 }
 if ((flags & RENAME_NOREPLACE) && nent) {
  dtfs_unlock_two_dirs(old_dir, new_dir);
  return -EEXIST;
 }
 if ((flags & RENAME_EXCHANGE) && !nent) {
  dtfs_unlock_two_dirs(old_dir, new_dir);
  return -ENOENT;
 }
 if (!(flags & RENAME_EXCHANGE) && nent && !d_inode(new)) {
  atomic64_inc(&sbi->ev_rename_target_absent);
  pr_debug("dtfs: rename-over target dentry absent dir_ino=%lu name=%.*s flags=0x%x (no pin)\n",
           new_dir->i_ino, (int)nlen, (const char *)new->d_name.name, flags);
 }
 dtfs_unlock_two_dirs(old_dir, new_dir);

 put_unaligned_be64(old_dir->i_ino, body);
 put_unaligned_be64(new_dir->i_ino, body + 8);
 /* Expected inos make a replayed frame a no-op: once the old name is gone
  * or reused (whiteout, later CREATE in the same frame), the entry no
  * longer carries this ino and the server must skip the record. */
 put_unaligned_be64(d_inode(old) ? d_inode(old)->i_ino : 0, body + 16);
 put_unaligned_be64(d_inode(new) && d_inode(new) != d_inode(old) ?
                    d_inode(new)->i_ino : 0, body + 24);
 /* RENAME_WHITEOUT is stripped from the journal record: the client already
  * creates the whiteout with its own ino through the following J_CREATE.
  * Keeping the flag would make the server create a second whiteout with a
  * server-chosen ino, and every later client unlink of the name would trip
  * the name-reuse guard (ENOTEMPTY/EEXIST cascade observed under dockerd). */
 put_unaligned_be32(flags & ~(u32)RENAME_WHITEOUT, body + 32);
 put_unaligned_be32(olen, body + 36);
 put_unaligned_be32(nlen, body + 40);
 memcpy(body + hdr, old->d_name.name, olen);
 memcpy(body + hdr + olen, new->d_name.name, nlen);
 ret = dtfs_journal_append(sbi, DTFS_J_RENAME, body, hdr + olen + nlen, &seq);
 if (ret)
  return ret;
 if (flags & RENAME_WHITEOUT) {
  ret = dtfs_ino_alloc(sbi, &wono);
  if (ret)
   return ret;
  put_unaligned_be64(old_dir->i_ino, body);
  put_unaligned_be64(wono, body + 8);
  put_unaligned_be32((u32)(S_IFCHR | 0), body + 16);
  put_unaligned_be32(0, body + 20);
  put_unaligned_be32(0, body + 24);
  put_unaligned_be32(0, body + 28);
  put_unaligned_be32(olen, body + 32);
  memcpy(body + 36, old->d_name.name, olen);
  ret = dtfs_journal_append(sbi, DTFS_J_CREATE, body, 36 + olen, &wseq);
  if (ret)
   return ret;
 }
 dtfs_lock_two_dirs(old_dir, new_dir);
 oent = dtfs_dir_find_locked(odi, old->d_name.name, olen);
 if (!oent) {
  dtfs_unlock_two_dirs(old_dir, new_dir);
  return -ENOENT;
 }
 nent = dtfs_dir_find_locked(ndi, new->d_name.name, nlen);
 if (flags & RENAME_NOREPLACE && nent) {
  dtfs_unlock_two_dirs(old_dir, new_dir);
  return -EEXIST;
 }
 if (flags & RENAME_EXCHANGE) {
  u64 tino;
  struct dtfs_stat tstat;

  if (!nent) {
   dtfs_unlock_two_dirs(old_dir, new_dir);
   return -ENOENT;
  }
  tino = nent->ino;
  tstat = nent->stat;
  nent->ino = oent->ino;
  nent->stat = oent->stat;
  oent->ino = tino;
  oent->stat = tstat;
  {
   u64 tseq = nent->create_seq;

   nent->create_seq = oent->create_seq;
   oent->create_seq = tseq;
  }
 } else {
  struct dtfs_dir_ent *nent2;
  u64 ocseq = oent->create_seq;

  stat = oent->stat;
  if (nent)
   dtfs_dir_remove_locked(ndi, nent);
  dtfs_dir_remove_locked(odi, oent);
  nent2 = dtfs_dir_add_locked(sbi, ndi, new->d_name.name, nlen,
                              be64_to_cpu(stat.ino), &stat);
  if (nent2)
   nent2->create_seq = ocseq;
 }
 /* Directory link counts move only after every mutation succeeded: a
  * journal append failure above must leave the counts untouched.  The VFS
  * does not adjust them, so the fully-local path must (rmdir otherwise
  * underflows the parent: drop_nlink WARN, fsstress). */
 if (old_dir != new_dir) {
  bool old_isdir = d_inode(old) && S_ISDIR(d_inode(old)->i_mode);
  bool new_isdir = d_inode(new) && S_ISDIR(d_inode(new)->i_mode);

  if (flags & RENAME_EXCHANGE) {
   if (old_isdir && !new_isdir) {
    drop_nlink(old_dir);
    inc_nlink(new_dir);
   } else if (!old_isdir && new_isdir) {
    inc_nlink(old_dir);
    drop_nlink(new_dir);
   }
  } else if (old_isdir) {
   drop_nlink(old_dir);
   /* Replacing an existing (empty) directory in new_dir cancels the
    * addition: the target's '..' reference goes away as the source's
    * arrives (ext4 and the server path both net zero). */
   if (!(d_inode(new) && S_ISDIR(d_inode(new)->i_mode)))
    inc_nlink(new_dir);
  }
 }
 if (flags & RENAME_WHITEOUT) {
  struct dtfs_stat wstat;
  struct timespec64 now;
  u64 ns;

  memset(&wstat, 0, sizeof(wstat));
  ktime_get_real_ts64(&now);
  ns = timespec64_to_ns(&now);
  wstat.ino = cpu_to_be64(wono);
  wstat.atime_ns = wstat.mtime_ns = wstat.ctime_ns = cpu_to_be64(ns);
  wstat.mode = cpu_to_be32(S_IFCHR);
  wstat.nlink = cpu_to_be32(1);
  wstat.kind = cpu_to_be32(6);
  {
   struct dtfs_dir_ent *went =
    dtfs_dir_add_locked(sbi, odi, old->d_name.name, olen, wono, &wstat);

   if (went)
    went->create_seq = wseq;
  }
 }
 dtfs_unlock_two_dirs(old_dir, new_dir);
 return 0;
}

/* ---- local xattrs ---- */
static struct dtfs_local_xattr *dtfs_lx_find(struct dtfs_inode *di,
                                             const char *name, u32 nlen)
{
 struct dtfs_local_xattr *lx;

 list_for_each_entry(lx, &di->local_xattrs, node) {
  if (lx->nlen == nlen && !memcmp(lx->data, name, nlen))
   return lx;
 }
 return NULL;
}

static int dtfs_lx_store(struct dtfs_inode *di, const char *name, u32 nlen,
                         const void *value, u32 vlen, bool removed)
{
 struct dtfs_local_xattr *lx = dtfs_lx_find(di, name, nlen);

 if (lx) {
  list_del(&lx->node);
  kfree(lx);
 }
 lx = kmalloc(sizeof(*lx) + nlen + vlen, GFP_NOFS | __GFP_NOWARN);
 if (!lx)
  return -ENOMEM;
 lx->nlen = nlen;
 lx->vlen = vlen;
 lx->removed = removed;
 memcpy(lx->data, name, nlen);
 if (!removed && vlen)
  memcpy(lx->data + nlen, value, vlen);
 list_add_tail(&lx->node, &di->local_xattrs);
 return 0;
}

static void dtfs_inode_free_local(struct dtfs_inode *di)
{
 struct dtfs_dir_ent *ent, *etmp;
 struct dtfs_local_xattr *lx, *ltmp;

 list_for_each_entry_safe(ent, etmp, &di->dir_entries, node) {
  list_del(&ent->node);
  kfree(ent);
 }
 list_for_each_entry_safe(lx, ltmp, &di->local_xattrs, node) {
  list_del(&lx->node);
  kfree(lx);
 }
 kfree(di->local_target);
 di->local_target = NULL;
}

/* ---------------- LOOKUP_BATCH(40) cohort ---------------- */
/* Cold builds spend ~4e4 LOOKUP round trips each; overlay/dpkg fan-outs
 * issue many in parallel.  Park each plain lookup in a cohort like the read
 * path and let one worker frame up to DTFS_LOOKUP_BATCH_MAX of them into a
 * single RPC.  Gated by the server capability and the exclusive claim
 * (dcache is authoritative there, so no revalidation subtleties), and by
 * the lookup_batch module parameter for A/B. */
static void dtfs_lookup_req_put(struct dtfs_lookup_req *req)
{
 if (refcount_dec_and_test(&req->refs))
  kvfree(req);
}

static void dtfs_lookup_finish(struct dtfs_lookup_req *req, int result)
{
 if (req->inflight && req->sbi)
  atomic_dec(&req->sbi->lookup_inflight);
 req->result = result;
 complete(&req->done);
}

static void dtfs_lookup_queue_drain(struct dtfs_sb *sbi, int error)
{
 struct dtfs_lookup_req *req, *tmp;
 LIST_HEAD(local);

 spin_lock(&sbi->lookup_lock);
 list_splice_init(&sbi->lookup_queue, &local);
 spin_unlock(&sbi->lookup_lock);
 list_for_each_entry_safe(req, tmp, &local, node) {
  list_del_init(&req->node);
  dtfs_lookup_finish(req, error);
  dtfs_lookup_req_put(req);
 }
}

static void dtfs_lookup_work(struct work_struct *work)
{
 struct dtfs_lookup_worker *lw = container_of(work, struct dtfs_lookup_worker, work);
 struct dtfs_sb *sbi = lw->sbi;
 struct dtfs_lookup_req *reqs[DTFS_LOOKUP_BATCH_MAX];
 struct dtfs_lookup_req *req, *tmp;
 unsigned int count, i;
 LIST_HEAD(local);

 spin_lock(&sbi->lookup_lock);
 list_splice_init(&sbi->lookup_queue, &local);
 spin_unlock(&sbi->lookup_lock);
 if (list_is_singular(&local) &&
     atomic_read(&sbi->lookup_inflight) > 1 && !READ_ONCE(sbi->stopping)) {
  /* One more stay-open for the fan-out: overlay probes arrive in bursts
   * microseconds apart, so a lone request usually has company. */
  usleep_range(20, 60);
  spin_lock(&sbi->lookup_lock);
  list_splice_tail_init(&sbi->lookup_queue, &local);
  spin_unlock(&sbi->lookup_lock);
 }
 while (!list_empty(&local)) {
  struct dtfs_slot *slot;
  unsigned long deadline;
  size_t total, at, pos, len = 0;
  int ret;

  count = 0;
  list_for_each_entry_safe(req, tmp, &local, node) {
   if (count == DTFS_LOOKUP_BATCH_MAX)
    break;
   list_del_init(&req->node);
   reqs[count++] = req;
  }
  if (!count)
   break;
  if (READ_ONCE(sbi->stopping)) {
   for (i = 0; i < count; i++) {
    dtfs_lookup_finish(reqs[i], -ESHUTDOWN);
    dtfs_lookup_req_put(reqs[i]);
   }
   continue;
  }
  total = DTFS_BATCH_HEADER_BYTES + count * DTFS_LOOKUP_REC_BYTES;
  for (i = 0; i < count; i++)
   total += reqs[i]->len;
  ret = dtfs_rate(sbi, false, total, &deadline, false);
  if (ret)
   goto fail;
  {
   unsigned int lattempt = 0;
   unsigned int lmax = max_t(unsigned int, 4U, sbi->slots_count + 2U);

   for (;;) {
    len = 0;
    slot = dtfs_begin_op(sbi->sb, DTFS_LOOKUP_BATCH, deadline);
    if (IS_ERR(slot)) {
     ret = PTR_ERR(slot);
     if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
         ++lattempt < lmax && time_before(jiffies, deadline)) {
      atomic64_inc(&sbi->ev_reconnect_retries);
      continue;
     }
     goto fail;
    }
    put_unaligned_be32(count, slot->buffer);
    at = DTFS_BATCH_HEADER_BYTES;
    pos = DTFS_BATCH_HEADER_BYTES + count * DTFS_LOOKUP_REC_BYTES;
    for (i = 0; i < count; i++) {
     put_unaligned_be64(reqs[i]->dir_ino, slot->buffer + at);
     put_unaligned_be32(reqs[i]->len, slot->buffer + at + 8);
     memcpy(slot->buffer + pos, reqs[i]->name, reqs[i]->len);
     at += DTFS_LOOKUP_REC_BYTES;
     pos += reqs[i]->len;
    }
    ret = dtfs_exchange(sbi, slot, DTFS_LOOKUP_BATCH, 0, 0, 0, 0, 0,
                        total, &len);
    if (!ret && len < (size_t)count * DTFS_LOOKUP_REPLY_BYTES)
     ret = -EPROTO;
    if (!ret) {
     for (i = 0; i < count; i++) {
      u32 error = get_unaligned_be32(slot->buffer +
                                     i * DTFS_LOOKUP_REPLY_BYTES);

      if (!error)
       memcpy(&reqs[i]->stat, slot->buffer +
              i * DTFS_LOOKUP_REPLY_BYTES + 4, sizeof(reqs[i]->stat));
      reqs[i]->result = error ? -(int)error : 0;
     }
    }
    dtfs_slot_put(sbi, slot);
    if (ret && dtfs_transport_retryable(ret) && ++lattempt < lmax &&
        time_before(jiffies, deadline)) {
     atomic64_inc(&sbi->ev_reconnect_retries);
     continue;
    }
    break;
   }
  }
  atomic64_add(count, &sbi->ev_lookup_requests);
  atomic64_inc(&sbi->ev_lookup_batches);
  for (i = 0; i < count; i++) {
   dtfs_lookup_finish(reqs[i], ret ? ret : reqs[i]->result);
   dtfs_lookup_req_put(reqs[i]);
  }
  continue;
fail:
  for (i = 0; i < count; i++) {
   dtfs_lookup_finish(reqs[i], ret);
   dtfs_lookup_req_put(reqs[i]);
  }
 }
}
/* One name lookup through the cohort; fills *stat on success. */
static int dtfs_lookup_batch_rpc(struct dtfs_sb *sbi, u64 dir_ino,
                                 const unsigned char *name, u32 len,
                                 struct dtfs_stat *stat, bool inflight_held)
{
 struct dtfs_lookup_req *req;
 int ret;

 req = kvzalloc(sizeof(*req), GFP_NOFS | __GFP_NOWARN);
 if (!req) {
  if (inflight_held)
   atomic_dec(&sbi->lookup_inflight);
  return -ENOMEM;
 }
 req->sbi = sbi;
 req->inflight = inflight_held;
 req->dir_ino = dir_ino;
 req->len = len;
 memcpy(req->name, name, len);
 req->queued_ns = ktime_get_ns();
 refcount_set(&req->refs, 1);
 init_completion(&req->done);
 spin_lock(&sbi->lookup_lock);
 if (!sbi->lookup_initialized || READ_ONCE(sbi->stopping)) {
  spin_unlock(&sbi->lookup_lock);
  if (inflight_held)
   atomic_dec(&sbi->lookup_inflight);
  dtfs_lookup_req_put(req);
  return -ESHUTDOWN;
 }
 refcount_inc(&req->refs);
 list_add_tail(&req->node, &sbi->lookup_queue);
 if (!inflight_held) {
  atomic_inc(&sbi->lookup_inflight);
  req->inflight = true;
 }
 spin_unlock(&sbi->lookup_lock);
 queue_work(system_unbound_wq, &sbi->lookup_worker.work);
 if (!wait_for_completion_timeout(&req->done,
                                  2 * (unsigned long)DTFS_TIMEOUT)) {
  ret = -EBUSY;
 } else {
  ret = req->result;
  if (!ret)
   memcpy(stat, &req->stat, sizeof(*stat));
  atomic64_add(ktime_get_ns() - req->queued_ns, &sbi->ev_lookup_queue_ns);
 }
 dtfs_lookup_req_put(req);
 return ret;
}

static void dtfs_read_queue_drain(struct dtfs_sb *sbi, int error)
{
 struct dtfs_read_req *req, *tmp;
 LIST_HEAD(local);
 spin_lock(&sbi->read_lock);
 list_splice_init(&sbi->read_queue, &local);
 spin_unlock(&sbi->read_lock);
 list_for_each_entry_safe(req, tmp, &local, node) {
  list_del_init(&req->node);
  dtfs_read_finish(req, error, 0);
 }
}
/* Synchronous read of one page worth of data into a kernel buffer, served by
 * the read cohort: the caller holds no page lock while the RPC is in flight. */
static int dtfs_read_buffer_until(struct dtfs_sb *sbi, u64 ino, u64 fh,
                                  u64 offset, u64 wgen, void *buffer,
                                  bool no_disk, unsigned long deadline)
{
 struct dtfs_read_req *req;
 unsigned int index;
 int ret;
 atomic64_inc(&sbi->ev_read_buffer);
 /* The request owns its staging buffer (inline in the allocation): an
  * abandoned worker may still write there, so it must never point at the
  * caller's memory.  The waiter copies out after completion. */
 req = kvmalloc(sizeof(*req) + PAGE_SIZE, GFP_NOFS | __GFP_NOWARN);
 if (!req)
  return -ENOMEM;
 memset(req, 0, sizeof(*req));
 req->sbi = sbi;
 req->buffer = req + 1;
 req->ino = ino;
 req->fh = dtfs_stateless_data(sbi) ? 0 : fh;
 req->offset = offset;
 req->size = PAGE_SIZE;
 req->no_disk = no_disk;
 req->queued_ns = ktime_get_ns();
 req->epoch = READ_ONCE(sbi->claim_epoch);
 req->wgen = wgen;
 req->deadline = deadline;
 refcount_set(&req->refs, 1);
 init_completion(&req->done);
 dtfs_fh_track_inc(sbi, req->fh);   /* D5: see dtfs_readpage */
 spin_lock(&sbi->read_lock);
 if (!sbi->read_workers_initialized || READ_ONCE(sbi->stopping)) {
  spin_unlock(&sbi->read_lock);
  dtfs_fh_track_dec(sbi, req->fh);
  dtfs_read_req_put(req);
  return -ESHUTDOWN;
 }
 refcount_inc(&req->refs);
 list_add_tail(&req->node, &sbi->read_queue);
 atomic_inc(&sbi->read_inflight);
 spin_unlock(&sbi->read_lock);
 index = (unsigned int)atomic_inc_return(&sbi->read_cursor) % dtfs_read_worker_count();
 queue_work(system_unbound_wq, &sbi->read_workers[index].work);
 ret = dtfs_read_wait(sbi, req);
 if (ret) {
  WRITE_ONCE(req->abandoned, true);
  /* Publish the abandon flag before we release the request reference and
   * (in the fault path) unlock the page; the worker checks it with a
   * READ_ONCE immediately before storing, so a worker racing the timeout
   * must either observe the flag and skip the store, or finish before we
   * proceed.  Visibility only: the worker's own request and page references
   * keep both objects alive regardless of this fence. */
  smp_mb();
  atomic64_inc(&sbi->ev_read_abandoned);
  if (ret == -ETIMEDOUT)
   ret = dtfs_read_plane_dead(sbi) ? -EIO : -EBUSY; /* EIO: dead plane; else backpressure */
 } else {
  ret = dtfs_read_result_errno(sbi, req->result);
  if (!ret)
   memcpy(buffer, req->buffer, PAGE_SIZE);
 }
 dtfs_read_req_put(req);
 return ret;
}
static int dtfs_read_buffer(struct dtfs_sb *sbi, u64 ino, u64 fh, u64 offset,
                            u64 wgen, void *buffer, bool no_disk)
{
 return dtfs_read_buffer_until(sbi, ino, fh, offset, wgen, buffer, no_disk, 0);
}
/* Page faults enqueue into the mount's read cohort instead of issuing one
 * RPC each; concurrent faults share a READ_BATCH frame.  The page lock is
 * held by the waiting task and the worker only copies bytes via kmap. */
static int dtfs_readpage(struct file *file, struct page *page)
{
 struct inode *inode = page->mapping->host;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_read_req *req;
 unsigned long budget_deadline = dtfs_pressure_deadline();
 unsigned long pressure_start = jiffies;
 unsigned int sleep_ms = DTFS_BUDGET_SLEEP_MIN_MS;
 bool waited = false;
 bool fast_reclaim_done = false;
 int ret;
 /* B01 truncate-regrow: an authoritative-hole page is answered with zeros
  * here and never reaches the wire -- the server may still hold the
  * pre-truncate bytes until the journal SETATTR is applied, and reading
  * them back is the resurrection the gate caught.  The page arrives locked
  * (read_folio contract), so a racing writer serializes on the same lock. */
 if (dtfs_ext_authoritative_hole(inode, page->index)) {
  zero_user(page, 0, PAGE_SIZE);
  flush_dcache_page(page);
  SetPageUptodate(page);
  /* read_folio contract: every return path leaves the page unlocked (the
    * shared out: below); skipping this leaked PG_locked and the mmap fault
    * waited on it forever (B01 fix verification window, mmap leg). */
  unlock_page(page);
  return 0;
 }
 for (;;) {
  ret = dtfs_page_try_reserve(page);
  if (ret >= 0)
   break;
  /* Never wait for the budget with the page lock held. */
  unlock_page(page);
  waited = true;
  /* D3 bounded fallback: a STALLED drain cannot admit the page by waiting;
   * one forced reclaim, then a retryable -EBUSY (page stays !uptodate, the
   * next fault retries).  No 120 s sleep behind a dead drain. */
  if (dtfs_drain_stalled(sbi)) {
   if (!fast_reclaim_done) {
    fast_reclaim_done = true;
    dtfs_reclaim_clean(sbi->sb, true);
    lock_page(page);
    if (PageUptodate(page)) {
     dtfs_pressure_note_wait(sbi, pressure_start);
     ret = 0;
     goto out;
    }
    continue;
   }
   atomic64_inc(&dtfs_pool.admit_fast_busy);
   dtfs_pressure_note_wait(sbi, pressure_start);
   return -EBUSY;
  }
  dtfs_pressure_maybe_report(sbi, DTFS_PRESSURE_READ, pressure_start, PAGE_SIZE);
  ret = dtfs_budget_wait(sbi, budget_deadline, &sleep_ms);
  if (ret) {
   dtfs_pressure_report(sbi, DTFS_PRESSURE_READ,
                        jiffies_to_msecs(jiffies - pressure_start), PAGE_SIZE);
   dtfs_pressure_note_wait(sbi, pressure_start);
   return ret;
  }
  lock_page(page);
  if (PageUptodate(page)) {
   dtfs_pressure_note_wait(sbi, pressure_start);
   ret = 0;
   goto out; /* another fault filled the page while we waited */
  }
 }
 if (waited)
  dtfs_pressure_note_wait(sbi, pressure_start);
 if (jiffies_to_msecs(jiffies - pressure_start) >= 1)
  atomic64_inc(&sbi->ev_write_slow);
 ret = 0;   /* 1/0 from the reserve loop is ownership, not an error code */
 req = kzalloc(sizeof(*req), GFP_NOFS | __GFP_NOWARN);
 if (!req) {
  ret = -ENOMEM;
  goto out;
 }
 req->page = page;
 req->sbi = sbi;
 req->ino = inode->i_ino;
 /* Lease-expiry refresh: the inode's repairable handle comes first; the
  * open file's own handle is only the cold-cache source.  Under v0.2
  * STATELESS_DATA, reads address by ino alone (fh=0). */
 if (dtfs_stateless_data(sbi)) {
  req->fh = 0;
 } else {
  req->fh = dtfs_read_fh_get(inode);
  if (!req->fh && file && file->private_data)
   req->fh = ((struct dtfs_file *)file->private_data)->fh;
 }
 req->offset = page_offset(page);
 req->size = PAGE_SIZE;
 /* UC-031 A1 swallows O_DIRECT for cache/page-cache semantics, but the
  * Phase 4 disk tier still honours it: a direct read never consults or
  * populates the local disk cache (fault-injection evidence in K4). */
 req->no_disk = file && (file->f_flags & O_DIRECT);
 req->queued_ns = ktime_get_ns();
 req->epoch = READ_ONCE(sbi->claim_epoch);
 req->wgen = atomic64_read(&DTFS_I(inode)->write_gen);
 refcount_set(&req->refs, 1);
 init_completion(&req->done);
 dtfs_fh_track_inc(sbi, req->fh);   /* D5: CLOSE must not overtake this frame */
 spin_lock(&sbi->read_lock);
 if (!sbi->read_workers_initialized || READ_ONCE(sbi->stopping)) {
  spin_unlock(&sbi->read_lock);
  dtfs_fh_track_dec(sbi, req->fh);
  dtfs_page_unreserve(page);
  dtfs_read_req_put(req);
  ret = -ESHUTDOWN;
  goto out;
 }
 get_page(page);           /* keeps the page alive for the worker's store */
 refcount_inc(&req->refs); /* the queue/worker reference */
 list_add_tail(&req->node, &sbi->read_queue);
 atomic_inc(&sbi->read_inflight);
 spin_unlock(&sbi->read_lock);
 {
  unsigned int index = (unsigned int)atomic_inc_return(&sbi->read_cursor) %
                       dtfs_read_worker_count();
  queue_work(system_unbound_wq, &sbi->read_workers[index].work);
 }
 /* Bounded, killable wait (S1).  A signal, an in-flight unmount or the
  * timeout abandons the request: the worker sees the flag, skips the store
  * and drops its reference; we never touch the struct after our own put.
  * EBUSY is the documented retryable backpressure.  B10 w16: when the
  * read plane has been latched dead past its transport budget (the worker
  * already burned it), the wait ends in -EIO -- a deterministic error, not
  * another retryable budget. */
 ret = dtfs_read_wait(sbi, req);
 if (ret) {
  WRITE_ONCE(req->abandoned, true);
  /* Publish the abandon flag before we release the request reference and
   * (in the fault path) unlock the page; the worker checks it with a
   * READ_ONCE immediately before storing, so a worker racing the timeout
   * must either observe the flag and skip the store, or finish before we
   * proceed.  Visibility only: the worker's own request and page references
   * keep both objects alive regardless of this fence. */
  smp_mb();
  atomic64_inc(&sbi->ev_read_abandoned);
  if (ret == -ETIMEDOUT)
   ret = dtfs_read_plane_dead(sbi) ? -EIO : -EBUSY;
 } else {
  ret = dtfs_read_result_errno(sbi, req->result);
  if (!ret) {
   flush_dcache_page(page);
   SetPageUptodate(page);
  }
 }
 dtfs_read_req_put(req);
out:
 /* Only deterministic errors poison a page; transient backpressure
  * (EAGAIN/EBUSY/ETIMEDOUT/EINTR/ERESTARTSYS/transport) leaves the page
  * !uptodate so the next read retries (C4). */
 if (ret)
 if (ret && !dtfs_wb_retryable(ret))
  SetPageError(page);
 unlock_page(page);
 return ret;
}
static void dtfs_readahead(struct readahead_control *rac)
{
 struct page **pages, *page;
 struct inode *inode=rac->mapping->host;
 struct dtfs_sb *rsbi_top = DTFS_SB(inode->i_sb);
 struct dtfs_slot_pool *pool = dtfs_data_pool(rsbi_top);
 bool stateless = dtfs_stateless_data(rsbi_top);
 struct dtfs_file *df=rac->file?rac->file->private_data:NULL;
 struct dtfs_slot *slot;
 unsigned int count,i,max_pages=DTFS_MAX_PAYLOAD/PAGE_SIZE;
 unsigned int want=readahead_count(rac);
 unsigned long deadline;
 size_t len=0,offset,bytes;
 u64 ra_fh = stateless ? 0 : dtfs_read_fh_get(inode);
 u32 read_flags = READ_ONCE(rsbi_top->prefetch_warm_task) == current ?
                  DTFS_READ_FLAG_NOHEAT : 0;
 u64 fill_epoch;
 u64 fill_wgen;
 unsigned long owned[DTFS_MAX_PAYLOAD / PAGE_SIZE / BITS_PER_LONG];
 int ret;
 void *address;

 if (!stateless && !ra_fh && df)
  ra_fh = df->fh;
 atomic64_inc(&DTFS_SB(inode->i_sb)->ev_ra_windows);
 /* G11 W2: an inode with staged bytes must not have its window filled from
  * the server -- a staged page may be newer than the server's copy and its
  * page-cache page may have been reclaimed.  Decline so every miss goes
  * through the fault path (and dtfs_stage_serve). */
 if (dtfs_stage_inode_active(inode)) {
  while ((page = readahead_page(rac))) {
   unlock_page(page);
   put_page(page);
  }
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_ra_declined);
  return;
 }
 /* Random 4 KiB misses: the VFS asks for one page (do_page_cache_ra) or a
  * small init window.  Serving those here means one synchronous READ(9) per
  * miss and leaves the READ_BATCH cohort unused; decline instead so
  * dtfs_readpage() enqueues the miss and concurrent misses coalesce into one
  * server op.  Sequential streams ramp the VFS window (get_next_ra_size:
  * 4 -> 16 -> 48 -> 256) and keep the whole-window read.
  *
  * The mount-prefetch warm task is exempt (D01-C4): it issues explicit
  * whole-file windows and the VFS clamps each to the file's page count, so
  * a hot file of <= ra_random_max pages would be declined here and never
  * cached -- the mount returned "prefetched" with every first read paying
  * the fault path (the 16 KiB hot files cost 32 data RPCs on the D01 gate).
  * The task marker is the same one that turns off the server hot accounting
  * for these frames. */
 if (want && want <= READ_ONCE(dtfs_ra_random_max) &&
     READ_ONCE(DTFS_SB(inode->i_sb)->prefetch_warm_task) != current) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_ra_declined);
  while ((page = readahead_page(rac))) {
   unlock_page(page);
   put_page(page);
  }
  return;
 }
 /* The page vector is too large for the kernel stack. */
 pages=kcalloc(max_pages,sizeof(*pages),GFP_NOFS|__GFP_NOWARN);
 if(!pages)return;              /* readahead is best effort */
 for(;;){
  bool reclaimed=false;
  unsigned int ra_tries=0;

  count=0;
  while(count<max_pages && (page=readahead_page(rac)))pages[count++]=page;
  if(!count)break;
retry_reserve:
  ret=0;
  memset(owned,0,sizeof(owned));
  for(i=0;i<count;i++){
   /* A truncate can drop a page out of the mapping while the reclaim
    * below runs unlocked; such a window is abandoned (the fault path
    * re-faults whatever the file still covers). */
   if(pages[i]->mapping!=inode->i_mapping||
      pages[i]->index!=pages[0]->index+i){ret=-EIO;break;}
   ret=dtfs_page_try_reserve(pages[i]);
   if(ret<0){ret=-EAGAIN;break;}
   if(ret>0)
    __set_bit(i,owned);
  }
  if(ret<0){
   if(ret==-EAGAIN)
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_ra_reserve_fail);
   /* Rank 2 (A10): a window that races a temporarily full page budget
    * used to be abandoned outright; the VFS then served the same bytes as
    * single-page faults, one READ frame per page (the field's 96 %
    * single-page sequential stream).  Bounded clean-page reclaim
    * retries (up to 5) keep the window on the fast path.  Each retry
    * first RELEASES the charges this window itself already took (the
    * owned[] pages are still locked here): those charges are exactly what
    * the window needs back, and reclaim cannot free pages this call is
    * holding a reference to -- leaving them attached made every retry
    * start from the same deficit (VM: one window out of 259 still
    * exhausted five retries).  A single reclaim can also legitimately
    * free nothing when another task holds the reclaim mutex (it trylocks
    * and reports -1).  Reclaim must never run under page locks, so every
    * page is unlocked around it and re-locked before the retry (the
    * reservation loop above then sees the same all-locked state as the
    * first attempt, with owned[] re-memset). */
   if(ret==-EAGAIN&&ra_tries<5&&
      !READ_ONCE(DTFS_SB(inode->i_sb)->stopping)){
    reclaimed=true;
    ra_tries++;
    for(i=0;i<count;i++){
     if(test_bit(i,owned))
      dtfs_page_unreserve(pages[i]);
    }
    for(i=0;i<count;i++)unlock_page(pages[i]);
    /* The mount-wide reclaim cursor often points past the read front (the
     * pages beyond it are not cached yet) and frees nothing; keep the
     * bounded sweep going until it makes progress (or the sweep bound is
     * spent).  -1 means another task holds the reclaim mutex; yield briefly
     * (all page locks are already dropped above) so concurrent readers wait
     * for the active sweep instead of burning retries and abandoning their
     * 1 MiB readahead window to single-page faults. */
    for(i=0;i<16;i++){
     long r = dtfs_reclaim_clean(DTFS_SB(inode->i_sb)->sb,false);
     if(r>0)
      break;
     if(r<0)
      usleep_range(50, 150);
    }
    for(i=0;i<count;i++)lock_page(pages[i]);
    goto retry_reserve;
   }
   goto complete;
  }
  if(reclaimed)
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_ra_retry_ok);
  ret=0;
  /* B10 w16: the window read is the first wire access of a sequential
   * stream; a latched-dead plane must not burn another transport budget on
   * it.  The pages stay !uptodate and the fault path answers -EIO at once
   * (stage-backed inodes never reach here: they decline above). */
  /* B01 truncate-regrow (peer design 5): an all-hole window -- the inode's
   * written-extent map is authoritative and none of the pages was written
   * since the reset -- completes locally without a wire round trip.  This
   * is the regrow read of a freshly truncated file.  Mixed windows keep
   * the batched RPC and zero-overlay their hole pages after it (the
   * completion loop), so hole bytes can never surface and the batch is
   * never split. */
  if (DTFS_I(inode)->ext_authoritative && !DTFS_I(inode)->ext_degraded) {
   bool all_holes = true;

   for (i = 0; i < count; i++) {
    if (!dtfs_ext_authoritative_hole(inode, pages[i]->index)) {
     all_holes = false;
     break;
    }
   }
   if (all_holes) {
    ret = 0;
    for (i = 0; i < count; i++) {
     if (!PageUptodate(pages[i])) {
      zero_user(pages[i], 0, PAGE_SIZE);
      flush_dcache_page(pages[i]);
      SetPageUptodate(pages[i]);
     }
     unlock_page(pages[i]);
    }
    goto complete_unlocked;
   }
  }
  /* v0.3 deadlock fix: unlock readahead pages BEFORE any blocking/RPC work
   * (dtfs_rate, dtfs_qos_pace_io, dtfs_read_fh_open, or local/TCP read).
   * Pages remain pinned by their page references and are re-locked via
   * trylock_page when filling. */
  for (i = 0; i < count; i++)
   unlock_page(pages[i]);
  if (dtfs_read_plane_dead(DTFS_SB(inode->i_sb))) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_read_plane_dead_fails);
   ret=-EIO;
   goto complete_unlocked;
  }
  ret=dtfs_rate(DTFS_SB(inode->i_sb),false,count*PAGE_SIZE,&deadline,false);
  if(ret)goto complete_unlocked;
  ret=dtfs_qos_pace_io(DTFS_SB(inode->i_sb),false,count*PAGE_SIZE,deadline);
  if(ret)goto complete_unlocked;
  if(!stateless && !ra_fh){
   int oerr = 0;

   ra_fh = dtfs_read_fh_open(inode, &oerr, false);
   if(!ra_fh){ ret = oerr ? oerr : -EIO; goto complete_unlocked; }
  }
  /* v0.3 zero-copy in-kernel local transport read_pages fast path. */
  if (DTFS_SB(inode->i_sb)->transport_local &&
      DTFS_SB(inode->i_sb)->local_ops &&
      DTFS_SB(inode->i_sb)->local_ops->read_pages &&
      DTFS_SB(inode->i_sb)->local_sess) {
   struct dtfs_sb *rsbi = DTFS_SB(inode->i_sb);
   ssize_t got;
   bool repaired = false;
   int oerr = 0;

   for (;;) {
    fill_epoch = READ_ONCE(rsbi->claim_epoch);
    fill_wgen = atomic64_read(&DTFS_I(inode)->write_gen);
    ret = dtfs_inflight_acquire(rsbi, count * PAGE_SIZE, deadline);
    if (ret)
     goto complete_unlocked;
    if (!stateless)
     dtfs_fh_track_inc(rsbi, ra_fh);
    atomic64_inc(&rsbi->ev_ra_read_frames);
    got = rsbi->local_ops->read_pages(rsbi->local_sess, inode->i_ino, ra_fh,
                                      page_offset(pages[0]), pages, count, 0,
                                      count * PAGE_SIZE, read_flags);
    if (!stateless)
     dtfs_fh_track_dec(rsbi, ra_fh);
    dtfs_inflight_release(rsbi, count * PAGE_SIZE);
    if (got >= 0) {
     dtfs_read_plane_ok(rsbi);
     len = (size_t)got;
     ret = 0;
     break;
    }
    ret = (int)got;
    if (stateless || !dtfs_read_handle_error(ret) || repaired)
     break;
    dtfs_read_fh_discard(inode, ra_fh);
    ra_fh = dtfs_read_fh_open(inode, &oerr, false);
    repaired = true;
    if (!ra_fh) {
     ret = oerr ? oerr : ret;
     break;
    }
   }
   if (!ret) {
    loff_t cur_size = i_size_read(inode);
    bool lagging = DTFS_I(inode)->dirty_listed ||
                   mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
                   mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
                   dtfs_stage_inode_active(inode);

    for (i = 0; i < count; i++) {
     loff_t p_off = page_offset(pages[i]);
     size_t want_bytes = p_off < cur_size ?
      (size_t)min_t(loff_t, PAGE_SIZE, cur_size - p_off) : 0;

     offset = i * PAGE_SIZE;
     bytes = offset < len ? min_t(size_t, PAGE_SIZE, len - offset) : 0;
     if (!trylock_page(pages[i]))
      continue;
     if (!PageUptodate(pages[i])) {
      if (dtfs_ext_authoritative_hole(inode, pages[i]->index)) {
       zero_user(pages[i], 0, PAGE_SIZE);
       flush_dcache_page(pages[i]);
       SetPageUptodate(pages[i]);
      } else if (bytes < want_bytes && lagging) {
       atomic64_inc(&rsbi->ev_read_short_in_size);
      } else {
       if (bytes < PAGE_SIZE)
        zero_user(pages[i], bytes, PAGE_SIZE - bytes);
       flush_dcache_page(pages[i]);
       SetPageUptodate(pages[i]);
      }
     }
     unlock_page(pages[i]);
    }
   }
   goto complete_unlocked;
  }
  {
   struct dtfs_sb *rsbi = DTFS_SB(inode->i_sb);
   unsigned int rattempt = 0;
   unsigned int rmax = max_t(unsigned int, 4U, pool->slots_count + 2U);
   bool repaired = false;
   int oerr = 0;

   slot = NULL;
   for (;;) {
    slot = dtfs_begin_op_pool(inode->i_sb, pool, DTFS_READ, deadline);
    if (IS_ERR(slot)) {
     ret = PTR_ERR(slot);
     slot = NULL;
     if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
         ++rattempt < rmax && time_before(jiffies, deadline)) {
      atomic64_inc(&rsbi->ev_reconnect_retries);
      continue;
     }
     break;
    }
    fill_epoch = READ_ONCE(rsbi->claim_epoch); /* L2 */
    fill_wgen = atomic64_read(&DTFS_I(inode)->write_gen);
    if (!stateless)
     dtfs_fh_track_inc(rsbi, ra_fh); /* D5 */
    atomic64_inc(&rsbi->ev_ra_read_frames);
    ret = dtfs_exchange(rsbi, slot, DTFS_READ, inode->i_ino, ra_fh,
                        page_offset(pages[0]), count * PAGE_SIZE, read_flags,
                        0, &len);
    if (!stateless)
     dtfs_fh_track_dec(rsbi, ra_fh);
    if (!ret)
     dtfs_read_plane_ok(rsbi); /* READ reply: plane alive */
    if (!ret)
     break;
    if (dtfs_transport_retryable(ret) && ++rattempt < rmax &&
        time_before(jiffies, deadline)) {
     dtfs_slot_put(rsbi, slot);
     slot = NULL;
     atomic64_inc(&rsbi->ev_reconnect_retries);
     continue;
    }
    if (stateless || !dtfs_read_handle_error(ret) || repaired)
     break;
    dtfs_slot_put(rsbi, slot);
    slot = NULL;
    dtfs_read_fh_discard(inode, ra_fh);
    ra_fh = dtfs_read_fh_open(inode, &oerr, false);
    repaired = true;
    if (!ra_fh) {
     ret = oerr ? oerr : ret;
     break;
    }
   }
  }
  if (!slot)
   goto complete_unlocked;
  if(!ret && len>count*PAGE_SIZE)ret=-EPROTO;
  if(!ret){
   loff_t cur_size = i_size_read(inode);
   bool lagging = DTFS_I(inode)->dirty_listed ||
                  mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
                  mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
                  dtfs_stage_inode_active(inode);
   for(i=0;i<count;i++){
    loff_t p_off = page_offset(pages[i]);
    size_t want_bytes = p_off < cur_size ?
     (size_t)min_t(loff_t, PAGE_SIZE, cur_size - p_off) : 0;
    offset=i*PAGE_SIZE;bytes=offset<len?min_t(size_t,PAGE_SIZE,len-offset):0;
    if(!trylock_page(pages[i]))continue;      /* someone else owns it */
    if(!PageUptodate(pages[i])){
     if(dtfs_ext_authoritative_hole(inode,pages[i]->index)){
      address=kmap(pages[i]);
      memset(address,0,PAGE_SIZE);
      kunmap(pages[i]);
      flush_dcache_page(pages[i]);
      SetPageUptodate(pages[i]);
     } else if (bytes < want_bytes && lagging) {
      /* Server lags async writeback/staging: leave !PageUptodate so fault
       * path retries rather than caching fabricated NULs. */
      atomic64_inc(&DTFS_SB(inode->i_sb)->ev_read_short_in_size);
     } else {
      address=kmap(pages[i]);
      if(bytes)memcpy(address,slot->buffer+offset,bytes);
      memset((char *)address+bytes,0,PAGE_SIZE-bytes);
      kunmap(pages[i]);
      flush_dcache_page(pages[i]);
      SetPageUptodate(pages[i]);
     }
    }
    unlock_page(pages[i]);
   }
   /* GAP-G5 / Rank 12: the window is network data this client already paid
    * for -- feed it into the memory rcache (unless the file exceeds 2x the
    * entire node rcache, where sequential streaming only self-evicts and
    * serializes all readers on rcache_lock) and the local disk tier so later
    * random/re-read hits find it.  Full pages only (a short tail is
    * zero-padded here and would poison the tier).  O_DIRECT opens never
    * populate the read caches. */
   if(!(rac->file && (rac->file->f_flags & O_DIRECT))){
    u64 rcap = READ_ONCE(dtfs_pool.rcache_cap);
    bool fill_rcache = rcap && (u64)i_size_read(inode) <= rcap * 2ULL;
    bool can_block_fill = (len >= PAGE_SIZE) && ((len & (PAGE_SIZE - 1)) == 0);
    for(i=0;i<count;i++){
     offset=i*PAGE_SIZE;bytes=offset<len?min_t(size_t,PAGE_SIZE,len-offset):0;
     if(bytes!=PAGE_SIZE){ can_block_fill = false; continue; }
     if(dtfs_ext_authoritative_hole(inode,pages[i]->index)){ can_block_fill = false; continue; }
     if(fill_rcache)
      dtfs_rcache_fill_data(DTFS_SB(inode->i_sb),inode->i_ino,
                            page_offset(pages[0])+offset,fill_epoch,fill_wgen,
                            slot->buffer+offset);
    }
    /* v0.3: coalesce whole full-page readahead windows into multi-page disk
     * cache entries (up to block_bytes) instead of 1-file-per-4KiB explosion. */
    if (can_block_fill && len >= PAGE_SIZE) {
     dtfs_disk_fill_data_len(DTFS_SB(inode->i_sb), inode->i_ino,
                             page_offset(pages[0]), fill_epoch,
                             slot->buffer, (u32)len);
    } else {
     for(i=0;i<count;i++){
      offset=i*PAGE_SIZE;bytes=offset<len?min_t(size_t,PAGE_SIZE,len-offset):0;
      if(bytes!=PAGE_SIZE)continue;
      if(dtfs_ext_authoritative_hole(inode,pages[i]->index))continue;
      dtfs_disk_fill_data(DTFS_SB(inode->i_sb),inode->i_ino,
                          page_offset(pages[0])+offset,fill_epoch,
                          slot->buffer+offset);
     }
    }
   }
  }
  dtfs_slot_put(DTFS_SB(inode->i_sb),slot);
complete_unlocked:
  dtfs_read_plane_fault(DTFS_SB(inode->i_sb), ret);
  /* Pages are unlocked here: never touch page-private accounting without
    * the page lock (reclaim may detach it concurrently).  A failed batch
    * keeps its budget charge until the pages are reclaimed. */
  for(i=0;i<count;i++){
   if(ret && !dtfs_wb_retryable(ret) && !dtfs_read_handle_error(ret))
    SetPageError(pages[i]);
   put_page(pages[i]);
  }
  continue;
complete:
  dtfs_read_plane_fault(DTFS_SB(inode->i_sb), ret);
  for(i=0;i<count;i++){
   if(ret){
    if(!dtfs_wb_retryable(ret) && !dtfs_read_handle_error(ret))
     SetPageError(pages[i]);
    /* Release only charges this call took; a page that arrived already
     * charged belongs to an earlier caller and keeps its charge (releasing
     * it here corrupted the budget accounting). */
    if(test_bit(i,owned))
     dtfs_page_unreserve(pages[i]);
   }
   unlock_page(pages[i]);put_page(pages[i]);
  }
 }
 kfree(pages);
}
/* Per-inode writeback handle.  It is only ever used for DTFS_WRITE, so an
 * O_WRONLY handle is enough and makes write-only descriptors work (audit:
 * the old O_RDWR-only ensure_wb excluded O_WRONLY files from writeback).
 * force=1 refreshes after ESTALE.  The state lock never spans an RTT on the
 * hot path: callers get the fh and release the lock before sending. */
static int dtfs_wb_ensure(struct inode *inode, u64 *fh_out)
{
 struct dtfs_inode *di = DTFS_I(inode);
 __be64 fh;
 size_t len;
 u64 opened;
 /* D3: bounded writeback path.  The journal gate and the OPEN/race loop are
  * both deadlined so a permanently failing journal or a server that keeps
  * reporting ESTALE cannot pin a dirty worker indefinitely. */
 unsigned int raw_gate_ms = READ_ONCE(dtfs_wb_meta_gate_ms);
 unsigned long gate_ms = raw_gate_ms
                         ? clamp_t(unsigned int, raw_gate_ms, 100U, 30000U)
                         : 0;
 unsigned long drain_cap = READ_ONCE(DTFS_SB(inode->i_sb)->drain_deadline);
 unsigned long ensure_deadline;
 int ret;

 ensure_deadline = jiffies + (raw_gate_ms
                              ? msecs_to_jiffies(gate_ms) : DTFS_TIMEOUT);
 if (drain_cap && time_after(ensure_deadline, drain_cap))
  ensure_deadline = drain_cap;
 if (!ensure_deadline)
  ensure_deadline = 1;
 /* Always pass a bounded deadline (never 0) so writeback workers cannot
  * block forever even when wb_meta_gate_ms is set to 0. */
 ret = dtfs_meta_gate_until(inode, ensure_deadline);
 if (ret)
  return ret;
 /* G14 backoff: while the server's handle index is saturated, every
  * writeback submission would otherwise hammer OPEN/EMFILE at flush rate.
  * Defer with the transient errno so the pages stay dirty and the flusher
  * simply comes back after the window. */
 if (time_before(jiffies, READ_ONCE(DTFS_SB(inode->i_sb)->wb_emfile_until))) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_emfile_backoff);
  return -EAGAIN;
 }
 if (READ_ONCE(dtfs_param_open_emfile_n)) {
  unsigned int v = READ_ONCE(dtfs_param_open_emfile_n);

  while (v && cmpxchg(&dtfs_param_open_emfile_n, v, v - 1) != v)
   v = READ_ONCE(dtfs_param_open_emfile_n);
  if (v) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_emfile);
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_open_err);
   WRITE_ONCE(DTFS_SB(inode->i_sb)->wb_emfile_until,
              jiffies + msecs_to_jiffies(100));
   return -EAGAIN;
  }
 }
 /* H20: the epoch guard must run BEFORE the cached-wb_fh and borrowed
  * live_fh fast paths in the loop below -- both return early, and a frame
  * that reused a pre-move handle would still reach the restarted server
  * where this ino names a different file.  Covers single/extent frames and
  * the WRITE_BATCH frame path alike. */
 if (READ_ONCE(DTFS_I(inode)->epoch) !=
     READ_ONCE(DTFS_SB(inode->i_sb)->claim_epoch)) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_epoch_stale);
  mapping_set_error(inode->i_mapping, -EIO);
  return -EIO;
 }

 for (;;) {
  mutex_lock(&di->wb_lock);
  if (di->wb_fh && !di->wb_stale) {
   /* Reuse, including after a concurrent ESTALE refresh: closing a live
    * handle here would break every other frame using it. */
   *fh_out = di->wb_fh;
   mutex_unlock(&di->wb_lock);
   return 0;
  }
  if (di->live_fh) {
   /* Borrow the open file's own handle: write+fsync+close workloads then
    * need no OPEN round trip at all.  A close racing this frame surfaces as
    * ESTALE/EBADF/ENOENT below and reopens a private handle. */
   *fh_out = di->live_fh;
   mutex_unlock(&di->wb_lock);
   return 0;
  }
  di->wb_fh = 0;
  di->wb_stale = false;
  mutex_unlock(&di->wb_lock);
  /* Never hold wb_lock across a network RPC: while the server sits at its
   * memory ceiling one OPEN can take seconds, and every writeback user of
   * this inode would queue behind it in D state (observed hung_task). */
  ret = dtfs_rpc(inode->i_sb, DTFS_OPEN, inode->i_ino, 0, 0, 0, O_WRONLY,
                 NULL, 0, &fh, sizeof(fh), &len);
  if (!ret && len != sizeof(fh))
   ret = -EPROTO;
  if (!ret && !be64_to_cpu(fh))
   ret = -EPROTO;
  if (ret) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_open_err);
   if (ret == -EMFILE) {
    /* Server handle index full: capacity, not a data error.  Count it,
     * arm the sb-wide backoff and stay transient. */
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_emfile);
    WRITE_ONCE(DTFS_SB(inode->i_sb)->wb_emfile_until,
               jiffies + msecs_to_jiffies(100));
    return -EAGAIN;
   }
   if (ret == -ENOENT && !atomic_read(&di->open_refs)) {
    mapping_set_error(inode->i_mapping, -ENOENT);
    clear_nlink(inode);
   }
   return ret;
  }
  opened = be64_to_cpu(fh);
  /* H22/H27: the OPEN can itself complete a reconnect whose CLAIM
   * publishes a new epoch -- the fresh handle may already address a reused
   * ino.  Recheck after every OPEN, not just at entry. */
  if (READ_ONCE(DTFS_I(inode)->epoch) !=
      READ_ONCE(DTFS_SB(inode->i_sb)->claim_epoch)) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_epoch_stale);
   dtfs_queue_close(inode, opened);
   mapping_set_error(inode->i_mapping, -EIO);
   return -EIO;
  }
  mutex_lock(&di->wb_lock);
  if (!di->wb_fh || di->wb_stale) {
   di->wb_fh = opened;
   di->wb_stale = false;
   *fh_out = opened;
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_open);
   mutex_unlock(&di->wb_lock);
   return 0;
  }
  mutex_unlock(&di->wb_lock);
  /* Raced: another opener won; ours is unused, close it asynchronously.  A
   * lead that keeps losing the race past the deadline gives up retryable
   * instead of looping forever. */
  dtfs_queue_close(inode, opened);
  if (time_after_eq(jiffies, ensure_deadline))
   return -ETIMEDOUT;
 }
}
/* Writable shared mmap and write(2) both need a writeback handle.  Opening a
 * copy of the caller's handle keeps the server-side permission subset check. */
static int dtfs_ensure_wb(struct file *file)
{
 struct inode *inode = file_inode(file);
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_file *df = file->private_data;
 __be64 fh;
 size_t len;
 int ret = 0;
 if (!(file->f_mode & FMODE_WRITE))
  return -EACCES;
 if (!df)
  return -EBADF;
 /* H18: a stale-generation inode must not start new writes. */
 if (READ_ONCE(di->epoch) != READ_ONCE(DTFS_SB(inode->i_sb)->claim_epoch)) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_epoch_stale);
  return -ESTALE;
 }
 /* Cache-first / local-first / stateless-data mmap never blocks on an eager
  * OPEN RPC when the idle writeback handle was released; dtfs_wb_ensure opens
  * lazily (or writeback skips OPEN completely under STATELESS_DATA). */
 if (dtfs_journal_ok(DTFS_SB(inode->i_sb)) ||
     dtfs_cache_first(DTFS_SB(inode->i_sb)) ||
     dtfs_stateless_data(DTFS_SB(inode->i_sb)))
  return 0;
 ret = dtfs_meta_gate(inode);
 if (ret)
  return ret;
 for (;;) {
  u64 stale = 0, opened;

  mutex_lock(&di->wb_lock);
  if (di->wb_fh && !di->wb_stale) {
   mutex_unlock(&di->wb_lock);
   return 0;
  }
  if (di->wb_fh) {
   stale = di->wb_fh;
   di->wb_fh = 0;
   di->wb_stale = false;
  }
  mutex_unlock(&di->wb_lock);
  if (stale)
   dtfs_queue_close(inode, stale);
  /* No RPC under wb_lock (see dtfs_wb_ensure). */
  ret = dtfs_rpc(inode->i_sb, DTFS_OPEN, inode->i_ino, df->fh, 0, 0, O_WRONLY,
                 NULL, 0, &fh, sizeof(fh), &len);
  if (!ret && len != sizeof(fh))
   ret = -EPROTO;
  if (!ret && !be64_to_cpu(fh))
   ret = -EPROTO;
  if (ret) {
   if (ret == -EMFILE) {
    /* Same capacity signal as dtfs_wb_ensure; the foreground writer keeps
     * the honest errno, but the sb-wide backoff stops writeback from
     * stacking more OPEN/EMFILE attempts behind it. */
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_open_emfile);
    WRITE_ONCE(DTFS_SB(inode->i_sb)->wb_emfile_until,
               jiffies + msecs_to_jiffies(100));
   }
   return ret;
  }
  opened = be64_to_cpu(fh);
  /* H22/H27: the OPEN can itself complete a reconnect whose CLAIM
   * publishes a new epoch -- the fresh handle may already address a reused
   * ino.  Recheck after every OPEN, not just at entry. */
  if (READ_ONCE(DTFS_I(inode)->epoch) !=
      READ_ONCE(DTFS_SB(inode->i_sb)->claim_epoch)) {
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_epoch_stale);
   dtfs_queue_close(inode, opened);
   mapping_set_error(inode->i_mapping, -EIO);
   return -EIO;
  }
  mutex_lock(&di->wb_lock);
  if (!di->wb_fh || di->wb_stale) {
   di->wb_fh = opened;
   di->wb_stale = false;
   mutex_unlock(&di->wb_lock);
   return 0;
  }
  mutex_unlock(&di->wb_lock);
  dtfs_queue_close(inode, opened);
 }
}
static void dtfs_wb_handle_stale(struct inode *inode, u64 fh)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 dead = 0;
 /* A stale handle means the server's view moved; elision provenances
  * recorded before this point must not be trusted. */
 atomic64_inc(&DTFS_SB(inode->i_sb)->dedup_epoch);
 mutex_lock(&di->wb_lock);
 if (di->wb_fh == fh) {
  di->wb_fh = 0;
  di->wb_stale = false;
  dead = fh;
 }
 if (di->live_fh == fh)
  di->live_fh = 0;
 mutex_unlock(&di->wb_lock);
 /* The private writeback handle is ours; forgetting it without a CLOSE
  * would pin the server-side handle whenever the error was reported by one
  * item of a mixed frame while the handle itself survived.  Closing an
  * already-dead handle is a harmless EBADF/ENOENT (queue-close ignores
  * both), so always release it.  The borrowed live_fh is owned by its file
  * and is closed on release -- never close it here. */
 if (dead)
  dtfs_queue_close(inode, dead);
}
static void dtfs_wb_release_idle_fh(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 u64 fh = 0;

 if (!READ_ONCE(di->wb_fh) || atomic_read(&di->open_refs) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) ||
     atomic_read(&di->stage_inflight) ||
     !xa_empty(&di->stage_pages))
  return;
 mutex_lock(&di->wb_lock);
 if (di->wb_fh && !atomic_read(&di->open_refs) &&
     !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
     !mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK) &&
     !atomic_read(&di->stage_inflight) &&
     xa_empty(&di->stage_pages)) {
  fh = di->wb_fh;
  di->wb_fh = 0;
  di->wb_stale = false;
 }
 mutex_unlock(&di->wb_lock);
 if (fh)
  dtfs_queue_close(inode, fh);
}
/* Handle-level failures that must be retried with a refreshed handle, never
 * surfaced as data errors: ESTALE (lease/epoch moved), EBADF (handle gone),
 * and ENOENT -- a racing close removes the borrowed live handle server-side
 * before the frame lands, and the server reports the unknown handle as
 * ENOENT.  The reported inode still exists; a genuinely reaped inode either
 * fails the refresh OPEN with ENOENT again (dtfs_wb_ensure) or has nlink 0
 * (dtfs_wb_inode_gone).  Returning ENOENT to close(2) was the dpkg
 * "/var/lib/dpkg/status close: No such file or directory" regression. */
static bool dtfs_wb_handle_error(int ret)
{
 return ret == -ESTALE || ret == -EBADF || ret == -ENOENT;
}
/* Send one contiguous page run as a single DTFS_WRITE frame.  Pages are
 * unlocked and carry PG_writeback; the caller owns their extra references. */
/* Send a request header plus a page run in one logical TCP write: the
 * header and every page chunk carry MSG_MORE until the final chunk, so the
 * kernel transmits the frame without copying the pages into a bounce buffer
 * (one copy less per byte).  TCP_NODELAY pushes the last chunk immediately. */
#ifdef ITER_SOURCE
#define DTFS_BVEC_SRC ITER_SOURCE
#else
#define DTFS_BVEC_SRC WRITE
#endif
static int dtfs_send_pages(struct dtfs_sb *sbi, struct dtfs_slot *slot,
                           const void *header, size_t hlen,
                           struct page **pages, unsigned int count, size_t bytes)
{
 struct msghdr msg = { .msg_flags = MSG_NOSIGNAL | MSG_MORE };
 struct kvec vec = { (void *)header, hlen };
 struct bio_vec bvec[32];
 unsigned int i = 0;
 size_t sent = 0;
 bool is_lo = ipv4_is_loopback(slot->pool->address.sin_addr.s_addr);
 int ret;
 if (bytes) {
  atomic64_t *tat = (is_lo && !READ_ONCE(dtfs_host_link_mbps)) ?
                    &dtfs_pool.host_bw.lo_tx_tat_ns :
                    &dtfs_pool.host_bw.tx_tat_ns;
  dtfs_host_bw_pace(tat, &dtfs_pool.host_bw.tx_bytes, hlen + bytes, false,
                    is_lo, slot->deadline);
 }
 while (hlen) {
  if (time_after_eq(jiffies, slot->deadline))
   return -ETIMEDOUT;
  slot->socket->sk->sk_sndtimeo = max_t(long, 1, slot->deadline-jiffies);
  ret = kernel_sendmsg(slot->socket, &msg, &vec, 1, hlen);
  if (ret <= 0) {
   if (ret && dtfs_signal_retryable(ret) && !fatal_signal_pending(current))
    continue;
   if (ret == -EAGAIN)
    return -ETIMEDOUT;
   return ret ? ret : -EPIPE;
  }
  if ((size_t)ret > hlen)
   return -EPROTO;
  atomic64_add(ret, &sbi->rpc_tx_bytes);
  vec.iov_base = (char *)vec.iov_base + ret;
  vec.iov_len -= ret;
  hlen -= ret;
 }
 while (i < count && sent < bytes) {
  unsigned int n = 0;
  size_t batch_bytes = 0;

  while (n < ARRAY_SIZE(bvec) && (i + n) < count && (sent + batch_bytes) < bytes) {
   size_t part = min_t(size_t, bytes - (sent + batch_bytes), PAGE_SIZE);

   bvec_set_page(&bvec[n], pages[i + n], (unsigned int)part, 0);
   batch_bytes += part;
   n++;
  }
  while (batch_bytes) {
   struct msghdr bmsg = {
    .msg_flags = (sent + batch_bytes == bytes) ? MSG_NOSIGNAL
                                               : (MSG_NOSIGNAL | MSG_MORE),
   };
   if (time_after_eq(jiffies, slot->deadline))
    return -ETIMEDOUT;
   slot->socket->sk->sk_sndtimeo = max_t(long, 1, slot->deadline - jiffies);
   iov_iter_bvec(&bmsg.msg_iter, DTFS_BVEC_SRC, bvec, n, batch_bytes);
   ret = sock_sendmsg(slot->socket, &bmsg);
   if (ret <= 0) {
    if (ret && dtfs_signal_retryable(ret) && !fatal_signal_pending(current))
     continue;
    if (ret == -EAGAIN)
     return -ETIMEDOUT;
    return ret ? ret : -EPIPE;
   }
   if ((size_t)ret > batch_bytes)
    return -EPROTO;
   atomic64_add(ret, &sbi->rpc_tx_bytes);
   sent += (size_t)ret;
   batch_bytes -= (size_t)ret;
   if (batch_bytes) {
    /* Advance bvec array past partially sent prefix. */
    size_t adv = (size_t)ret;
    unsigned int k = 0;

    while (k < n && adv >= bvec[k].bv_len) {
     adv -= bvec[k].bv_len;
     k++;
    }
    if (k > 0) {
     memmove(&bvec[0], &bvec[k], (n - k) * sizeof(bvec[0]));
     n -= k;
    }
    if (adv && n > 0) {
     bvec[0].bv_offset += (unsigned int)adv;
     bvec[0].bv_len -= (unsigned int)adv;
    }
   }
  }
  i += n;
 }
 return 0;
}
static inline bool dtfs_inode_dying(struct inode *inode)
{
 return !atomic_read(&inode->i_count) ||
        (READ_ONCE(inode->i_state) & (I_FREEING | I_WILL_FREE));
}

static int dtfs_exchange_pages(struct dtfs_sb *sbi, struct dtfs_slot *slot,
 unsigned int op, u64 ino, u64 fh, u64 offset, u64 size, u32 flags,
 struct page **pages, unsigned int count, size_t bytes, size_t *reply_len)
{
 struct dtfs_request req = {
  .magic = cpu_to_be32(DTFS_MAGIC), .version = cpu_to_be16(DTFS_VERSION),
  .opcode = cpu_to_be16(op), .ino = cpu_to_be64(ino), .fh = cpu_to_be64(fh),
  .offset = cpu_to_be64(offset), .size = cpu_to_be64(size),
  .flags = cpu_to_be32(flags), .payload_len = cpu_to_be32(bytes),
 };
 struct dtfs_response rsp;
 u64 id = atomic64_inc_return(&sbi->request_id);
 u64 ex_t0 = ktime_get_ns();
 u32 error, len;
 int ret;
 if (op < DTFS_RPC_OP_MAX)
  atomic64_inc(&sbi->rpc_ops[op]);
 /* W2: only a granted write frame may exceed the legacy 1 MiB payload. */
 if (bytes > dtfs_wb_frame_max(sbi))
  return -E2BIG;
 req.request_id = cpu_to_be64(id);
 ret = dtfs_send_pages(sbi, slot, &req, sizeof(req), pages, count, bytes);
 if (!ret)
  ret = dtfs_recv(sbi, slot, &rsp, sizeof(rsp));
 if (ret)
  goto failed;
 len = be32_to_cpu(rsp.payload_len);
 error = be32_to_cpu(rsp.error);
 if (be32_to_cpu(rsp.magic) != DTFS_MAGIC || be16_to_cpu(rsp.version) != DTFS_VERSION ||
     be16_to_cpu(rsp.opcode) != op || be64_to_cpu(rsp.request_id) != id ||
     len > DTFS_MAX_PAYLOAD || error > MAX_ERRNO) {
  ret = -EPROTO;
  goto failed;
 }
 if (len) {
  ret = dtfs_recv(sbi, slot, slot->buffer, len);
  if (ret)
   goto failed;
 }
 *reply_len = len;
 if (error != ESTALE)
  dtfs_slot_note_rpc(sbi, slot, ktime_get_ns() - ex_t0, bytes + len);
 if (error == ESTALE) {
  dtfs_disconnect(slot);
  dtfs_slot_backoff(slot);
 }
 return error ? -(int)error : 0;
failed:
 dtfs_disconnect(slot);
 if (ret == -ERESTARTSYS || ret == -ERESTARTNOINTR || ret == -ERESTARTNOHAND)
  ret = -EINTR;
 return ret;
}
static int dtfs_submit_pages(struct inode *inode, struct page **pages,
                             unsigned int count, pgoff_t start, size_t bytes)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_slot *slot;
 unsigned long deadline;
 unsigned int attempt;
 size_t len;
 u64 fh;
 int ret = 0;
 if (!count || !bytes)
  return 0;
 if (bytes > dtfs_wb_frame_max(sbi))
  return -E2BIG;
 /* H18: stale-generation inode -- never write into a reused ino. */
 if (READ_ONCE(DTFS_I(inode)->epoch) !=
     READ_ONCE(DTFS_SB(inode->i_sb)->claim_epoch)) {
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_epoch_stale);
  mapping_set_error(inode->i_mapping, -EIO);
  return -EIO;
 }
 {
  struct dtfs_slot_pool *pool = dtfs_data_pool(sbi);
  bool stateless = dtfs_stateless_data(sbi);
  ktime_t rpc0 = ktime_get();

  for (attempt = 0; attempt < 2; attempt++) {
   if (stateless) {
    fh = 0;
    dtfs_journal_kick_for_inode(sbi, inode);
   } else {
    ret = dtfs_wb_ensure(inode, &fh);
    if (ret)
     return ret;
    dtfs_fh_track_inc(sbi, fh);   /* D5: close must not overtake this frame */
   }
   ret = dtfs_rate(sbi, true, bytes, &deadline, true);
   if (!ret)
    ret = dtfs_qos_pace_io(sbi, true, bytes, deadline);
   if (ret) {
    if (!stateless)
     dtfs_fh_track_dec(sbi, fh);
    return ret;
   }
   /* v0.3 zero-copy local transport write_pages fast path (no TCP, no copy). */
   if (sbi->transport_local && sbi->local_ops && sbi->local_ops->write_pages &&
       sbi->local_sess) {
    u32 wflags = 0;
    u64 wsize = 0;
    ssize_t wrote;

    if (dtfs_write_mtime_cap(sbi)) {
     if (dtfs_journal_ok(sbi) ||
         (dtfs_local_dir_fastpath(sbi) && sbi->fsync_memory)) {
      wflags = DTFS_WRITE_FLAG_KEEP_MTIME;
     } else {
      struct timespec64 mts = inode_get_mtime(inode);
      u64 mns = timespec64_to_ns(&mts);

      if (mns) {
       wflags = DTFS_WRITE_FLAG_SET_MTIME;
       wsize = mns;
      }
     }
    }
    ret = dtfs_inflight_acquire(sbi, bytes, deadline);
    if (ret) {
     if (!stateless)
      dtfs_fh_track_dec(sbi, fh);
     return ret;
    }
    if (DTFS_WRITE < DTFS_RPC_OP_MAX)
     atomic64_inc(&sbi->rpc_ops[DTFS_WRITE]);
    wrote = sbi->local_ops->write_pages(sbi->local_sess, inode->i_ino, fh,
                                        ((u64)start) << PAGE_SHIFT,
                                        pages, count, 0, bytes, wflags, wsize);
    dtfs_inflight_release(sbi, bytes);
    if (!stateless)
     dtfs_fh_track_dec(sbi, fh);
    if (wrote >= 0) {
     ret = ((size_t)wrote == bytes) ? 0 : -EIO;
     goto wb_rpc_done;
    }
    ret = (int)wrote;
    if (stateless || !dtfs_wb_handle_error(ret))
     goto wb_rpc_done;
    atomic64_inc(&sbi->ev_wb_stale_retries);
    if (ret == -ENOENT)
     atomic64_inc(&sbi->ev_wb_enoent);
    dtfs_wb_handle_stale(inode, fh);
    continue;
   }
   /* G11 W4: while the send-stall demotion window is armed, bound a fresh
    * writeback RPC to the stall window so a frozen peer fails retryable in
    * ~2 s instead of holding a worker (and its PG_writeback pages) for the
    * full DTFS_TIMEOUT.  Barriers keep their own (longer) semantics through
    * their retry loops and the umount/degraded bounds. */
   if (dtfs_stage_stall_demote(sbi)) {
    unsigned long cap = jiffies + msecs_to_jiffies(clamp_t(uint,
         READ_ONCE(dtfs_cache_disk_dirty_stall_ms), 100U, 600000U));

    if (time_after(deadline, cap))
     deadline = cap;
   }
   slot = dtfs_begin_op_pool(inode->i_sb, pool, DTFS_WRITE, deadline);
   if (IS_ERR(slot)) {
    if (!stateless)
     dtfs_fh_track_dec(sbi, fh);
    return PTR_ERR(slot);
   }
   {
    u32 wflags = 0;
    u64 wsize = 0;

    if (dtfs_write_mtime_cap(sbi)) {
     if (dtfs_journal_ok(sbi) ||
         (dtfs_local_dir_fastpath(sbi) && sbi->fsync_memory)) {
      wflags = DTFS_WRITE_FLAG_KEEP_MTIME;
     } else {
      struct timespec64 mts = inode_get_mtime(inode);
      u64 mns = timespec64_to_ns(&mts);

      if (mns) {
       wflags = DTFS_WRITE_FLAG_SET_MTIME;
       wsize = mns;
      }
     }
    }
    if (sbi->has_data_channel) {
     bool was_written = READ_ONCE(DTFS_I(inode)->clientd_written);
     int was_fresh = atomic_xchg(&DTFS_I(inode)->fresh_write_pending, 0);
     loff_t cur_size = i_size_read(inode);

     WRITE_ONCE(DTFS_I(inode)->clientd_written, true);
     if (!was_written && was_fresh == 1 &&
         (READ_ONCE(sbi->data_caps) & DTFS_CAP_WRITE_FRESH) &&
         start == 0 && cur_size >= 0 && (u64)bytes >= (u64)cur_size)
      wflags |= DTFS_WRITE_FLAG_FRESH_INODE;
    }
    ret = dtfs_exchange_pages(sbi, slot, DTFS_WRITE, inode->i_ino, fh,
                              ((u64)start) << PAGE_SHIFT, wsize, wflags, pages,
                              count, bytes, &len);
   }
   if (!ret && (len != sizeof(__be64) ||
                get_unaligned_be64(slot->buffer) != bytes))
    ret = -EPROTO;
   dtfs_slot_put(sbi, slot);
   if (!stateless)
    dtfs_fh_track_dec(sbi, fh);
   if (stateless || !dtfs_wb_handle_error(ret))
    goto wb_rpc_done;
   /* Lease expired, or the borrowed/private handle was closed under us
    * (ENOENT included): reopen the handle once and resend this run.  A
    * second failure is deterministic and surfaces to the caller. */
   atomic64_inc(&sbi->ev_wb_stale_retries);
   if (ret == -ENOENT)
    atomic64_inc(&sbi->ev_wb_enoent);
   dtfs_wb_handle_stale(inode, fh);
  }
wb_rpc_done:
  {
   s64 rpc_ns = ktime_to_ns(ktime_sub(ktime_get(), rpc0));

   atomic64_inc(&sbi->ev_wb_rpc_count);
   atomic64_add(rpc_ns, &sbi->ev_wb_rpc_ns);
   if (rpc_ns > atomic64_read(&sbi->ev_wb_rpc_ns_max))
    atomic64_set(&sbi->ev_wb_rpc_ns_max, rpc_ns);
  }
 }
 return ret;
}
/* One contiguous page run inside a writeback frame. */
struct dtfs_wb_run {
 pgoff_t start;
 unsigned int pages;
 unsigned int first;   /* index into ctx->pages */
 size_t bytes;
};
struct dtfs_wb_ctx {
 struct page *pages[DTFS_WB_MAX_PAGES];
 unsigned int count;
 struct dtfs_wb_run runs[DTFS_BATCH_MAX_ITEMS];
 unsigned int run_count;
 size_t payload;      /* data bytes only; frame overheads are added per run count */
 /* W2: the aggregate this frame was collected under (dtfs_wb_frame_max at
  * collect time).  Submission re-checks the live grant; a frame above it is
  * re-dirtied and re-collected instead of being sent to a server that
  * never granted the larger geometry. */
 size_t frame_limit;
 bool stop;
 bool sync;   /* WB_SYNC_ALL: fsync/umount must see transient errors */
 /* G11 W2: this background frame may move to the disk staging lane instead
  * of the network (chosen by dtfs_writepages; sync/barrier frames never do). */
 bool stage;
 int error;
};
/* G11 W2/W4 (defined with the staging engine below): move one collected
 * background frame to the staging area; consumes the frame (finishes its
 * writeback) like dtfs_wb_flush() does.  inflight_held: the caller (the
 * async job demotion path) already has the frame counted in
 * wb_inflight_bytes, so the flush must not add it again and must fall back
 * to an inline submit (never to another queueable async job, which would
 * ping-pong with the demotion check forever). */
static void dtfs_stage_flush(struct inode *inode, struct dtfs_wb_ctx *ctx,
                             bool inflight_held);
static size_t dtfs_run_overhead(unsigned int runs)
{
 return runs > 1 ? DTFS_BATCH_HEADER_BYTES + (size_t)runs * DTFS_BATCH_ITEM_BYTES : 0;
}
/* Frame with two or more disjoint runs: one WRITE_BATCH(32) carrying up to 32
 * records (system-style page packs for random 4K writeback).  Per-item errnos
 * are honoured individually: transient items stay dirty, deterministic items
 * set the mapping error, and a frame where every item reports ESTALE is
 * retried once with a refreshed handle. */
static int dtfs_submit_batch_frame(struct inode *inode, struct dtfs_wb_ctx *ctx)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_slot_pool *pool = dtfs_data_pool(sbi);
 bool stateless = dtfs_stateless_data(sbi);
 struct dtfs_slot *slot;
 unsigned long deadline;
 unsigned int attempt, i, j;
 size_t len, at, copied;
 u64 fh;
 int ret = 0, hard;
 bool transient, all_stale, stale_seen;
 if (ctx->run_count < 2)
  return -EINVAL;
 /* H18: stale-generation inode -- never write into a reused ino. */
 if (READ_ONCE(DTFS_I(inode)->epoch) !=
     READ_ONCE(sbi->claim_epoch)) {
  atomic64_inc(&sbi->ev_wb_epoch_stale);
  mapping_set_error(inode->i_mapping, -EIO);
  return -EIO;
 }
 for (attempt = 0; attempt < 2; attempt++) {
  hard = 0;
  transient = false;
  all_stale = true;
  stale_seen = false;
  if (stateless) {
   fh = 0;
   dtfs_journal_kick_for_inode(sbi, inode);
  } else {
   ret = dtfs_wb_ensure(inode, &fh);
   if (ret)
    return ret;
   dtfs_fh_track_inc(sbi, fh);
  }
  ret = dtfs_rate(sbi, true, ctx->payload, &deadline, true);
  if (ret) {
   if (!stateless)
    dtfs_fh_track_dec(sbi, fh);
   return ret;
  }
  slot = dtfs_begin_op_pool(inode->i_sb, pool, DTFS_WRITE_BATCH, deadline);
  if (IS_ERR(slot)) {
   if (!stateless)
    dtfs_fh_track_dec(sbi, fh);
   return PTR_ERR(slot);
  }
  put_unaligned_be32(ctx->run_count, slot->buffer);
  at = DTFS_BATCH_HEADER_BYTES;
  for (i = 0; i < ctx->run_count; i++) {
   struct dtfs_wb_run *run = &ctx->runs[i];
   put_unaligned_be64(inode->i_ino, slot->buffer + at);
   put_unaligned_be64(fh, slot->buffer + at + 8);
   put_unaligned_be64((u64)run->start << PAGE_SHIFT, slot->buffer + at + 16);
   put_unaligned_be32((u32)run->bytes, slot->buffer + at + 24);
   at += DTFS_BATCH_ITEM_BYTES;
   for (j = 0, copied = 0; j < run->pages && copied < run->bytes; j++) {
    size_t part = min_t(size_t, run->bytes - copied, PAGE_SIZE);
    void *address = kmap(ctx->pages[run->first + j]);
    memcpy(slot->buffer + at, address, part);
    kunmap(ctx->pages[run->first + j]);
    at += part;
    copied += part;
   }
  }
  {
   u32 wflags = 0;
   u64 wsize = 0;

   if (dtfs_write_mtime_cap(sbi)) {
    if (dtfs_journal_ok(sbi) ||
        (dtfs_local_dir_fastpath(sbi) && sbi->fsync_memory)) {
     wflags = DTFS_WRITE_FLAG_KEEP_MTIME;
    } else {
     struct timespec64 mts = inode_get_mtime(inode);
     u64 mns = timespec64_to_ns(&mts);

     if (mns) {
      wflags = DTFS_WRITE_FLAG_SET_MTIME;
      wsize = mns;
     }
    }
   }
   if (sbi->has_data_channel) {
    atomic_set(&DTFS_I(inode)->fresh_write_pending, 0);
    WRITE_ONCE(DTFS_I(inode)->clientd_written, true);
   }
   ret = dtfs_exchange(sbi, slot, DTFS_WRITE_BATCH, inode->i_ino, fh, 0,
                       wsize, wflags, at, &len);
  }
  if (!ret && len != (size_t)ctx->run_count * DTFS_BATCH_REPLY_BYTES)
   ret = -EPROTO;
  if (!ret) {
   for (i = 0; i < ctx->run_count; i++) {
    struct dtfs_wb_run *run = &ctx->runs[i];
    u32 error = get_unaligned_be32(slot->buffer + i * DTFS_BATCH_REPLY_BYTES);
    u32 written = get_unaligned_be32(slot->buffer + i * DTFS_BATCH_REPLY_BYTES + 4);
    if (!error && written != run->bytes)
     error = EIO;
    if (!error) {
     all_stale = false;
     continue;
    }
    /* This run did not reach the server (a mixed frame can only report a
     * handle error per item when the handle died mid-frame): keep it dirty. */
    if (!dtfs_inode_dying(inode)) {
     struct dtfs_inode *bdi = DTFS_I(inode);

     atomic_inc(&bdi->stage_no_cancel);
     for (j = 0; j < run->pages; j++)
      set_page_dirty(ctx->pages[run->first + j]);
     atomic_dec(&bdi->stage_no_cancel);
    }
    if (!stateless && dtfs_wb_handle_error(-(int)error)) {
     if (error == ENOENT)
      atomic64_inc(&sbi->ev_wb_enoent);
     stale_seen = true;
     transient = true;
    } else if (dtfs_wb_retryable(-(int)error)) {
     all_stale = false;
     transient = true;
    } else {
     all_stale = false;
     if (!(error == ENOENT && inode->i_nlink == 0))
      mapping_set_error(inode->i_mapping, -(int)error);
     if (!hard)
      hard = -(int)error;
    }
   }
  }
  dtfs_slot_put(sbi, slot);
  if (!stateless)
   dtfs_fh_track_dec(sbi, fh);
  if (!stateless && !ret && stale_seen) {
   /* At least one item reported a dead handle.  Refresh so the next attempt
    * never reuses it; when every item was handle-dead, resend the whole
    * frame now (the remaining items were redirtied above). */
   atomic64_inc(&sbi->ev_wb_stale_retries);
   dtfs_wb_handle_stale(inode, fh);
   if (all_stale)
    continue;
  }
  if (!stateless && ret && dtfs_wb_handle_error(ret)) {
   atomic64_inc(&sbi->ev_wb_stale_retries);
   if (ret == -ENOENT)
    atomic64_inc(&sbi->ev_wb_enoent);
   dtfs_wb_handle_stale(inode, fh);
   continue;
  }
  if (ret)
   return ret;
  if (hard)
   return hard;
  return transient ? -EAGAIN : 0;
 }
 /* Exhausted both attempts with every item reporting ESTALE: deterministic
  * failure, never a silent success. */
 return ret ? ret : -ESTALE;
}
/* ---- Content-addressed write cache ----------------------------------------
 *
 * Every single-run writeback frame is hashed (crc32_le chains across pages)
 * and looked up in the per-mount content cache; entries hold exactly one copy
 * of a byte range regardless of how many inodes/offsets wrote it.  A
 * per-inode direct-mapped slot remembers the content hash last *successfully
 * stored* at an offset, tagged with the mount dedup epoch; when a rewrite
 * produces those same bytes (verified by exact memcmp against the cached
 * copy, so a hash collision can never elide), the frame is dropped without a
 * network write: the server already holds exactly those bytes at that
 * offset.  Elision is only enabled on an exclusive-claim mount, where this
 * client is the sole writer, and the epoch is bumped by claim moves, ESTALE
 * refreshes and truncation, so a stale slot can never elide.
 *
 * Memory: entry data is bounded by the mount's reserved dedup_budget (part of
 * the single memory cap) and evicted LRU.  The page cache, transport buffers
 * and this cache together never exceed cache_bytes.
 */
static u32 dtfs_pages_hash(struct page **pages, unsigned int count, size_t bytes)
{
 struct xxh64_state xxh;
 u64 digest;
 size_t done = 0;
 unsigned int i;

 xxh64_reset(&xxh, 0x44544653303134ULL);
 for (i = 0; i < count && done < bytes; i++) {
  size_t part = min_t(size_t, bytes - done, PAGE_SIZE);
  void *address = kmap_local_page(pages[i]);

  xxh64_update(&xxh, address, part);
  kunmap_local(address);
  done += part;
 }
 digest = xxh64_digest(&xxh);
 return (u32)(digest ^ (digest >> 32));
}
static bool dtfs_pages_equal(struct page **pages, unsigned int count, size_t bytes,
                             const unsigned char *data)
{
 size_t done = 0;
 unsigned int i;
 for (i = 0; i < count && done < bytes; i++) {
  size_t part = min_t(size_t, bytes - done, PAGE_SIZE);
  void *address = kmap_local_page(pages[i]);
  bool equal = !memcmp(address, data + done, part);
  kunmap_local(address);
  if (!equal)
   return false;
  done += part;
 }
 return true;
}
static bool dtfs_pages_dirty(struct page **pages, unsigned int count)
{
 unsigned int i;
 for (i = 0; i < count; i++)
  if (PageDirty(pages[i]))
   return true;
 return false;
}
static void dtfs_pages_copy(struct page **pages, unsigned int count, size_t bytes,
                            unsigned char *data)
{
 size_t done = 0;
 unsigned int i;
 for (i = 0; i < count && done < bytes; i++) {
  size_t part = min_t(size_t, bytes - done, PAGE_SIZE);
  void *address = kmap_local_page(pages[i]);
  memcpy(data + done, address, part);
  kunmap_local(address);
  done += part;
 }
}
#define DTFS_DEDUP_MAG_CAP 64U
static DEFINE_SPINLOCK(dtfs_dedup_mag_lock);
static struct {
 size_t cap;
 unsigned char *data;
} dtfs_dedup_mag[DTFS_DEDUP_MAG_CAP];
static unsigned int dtfs_dedup_mag_nr;
static void dtfs_dedup_mag_drain(void)
{
 for (;;) {
  unsigned char *buf = NULL;

  spin_lock(&dtfs_dedup_mag_lock);
  if (dtfs_dedup_mag_nr > 0) {
   dtfs_dedup_mag_nr--;
   buf = dtfs_dedup_mag[dtfs_dedup_mag_nr].data;
   dtfs_dedup_mag[dtfs_dedup_mag_nr].data = NULL;
   dtfs_dedup_mag[dtfs_dedup_mag_nr].cap = 0;
  }
  spin_unlock(&dtfs_dedup_mag_lock);
  if (!buf)
   break;
  kvfree(buf);
 }
}
static unsigned char *dtfs_dedup_buf_alloc(size_t bytes, size_t *cap_out)
{
 unsigned char *buf = NULL;
 size_t alloc_cap = bytes > (64U << 10) ?
  max_t(size_t, round_up(bytes, PAGE_SIZE), (size_t)DTFS_WRITE_FRAME_MAX) :
  round_up(bytes, PAGE_SIZE);
 unsigned int i;

 spin_lock(&dtfs_dedup_mag_lock);
 for (i = dtfs_dedup_mag_nr; i > 0; i--) {
  if (dtfs_dedup_mag[i - 1].cap >= alloc_cap) {
   buf = dtfs_dedup_mag[i - 1].data;
   alloc_cap = dtfs_dedup_mag[i - 1].cap;
   dtfs_dedup_mag_nr--;
   if (i - 1 != dtfs_dedup_mag_nr)
    dtfs_dedup_mag[i - 1] = dtfs_dedup_mag[dtfs_dedup_mag_nr];
   dtfs_dedup_mag[dtfs_dedup_mag_nr].data = NULL;
   dtfs_dedup_mag[dtfs_dedup_mag_nr].cap = 0;
   break;
  }
 }
 spin_unlock(&dtfs_dedup_mag_lock);
 if (buf) {
  *cap_out = alloc_cap;
  return buf;
 }
 buf = kvmalloc(alloc_cap, GFP_NOFS | __GFP_NOWARN);
 if (!buf) {
  dtfs_dedup_mag_drain();
  buf = kvmalloc(alloc_cap, GFP_NOFS | __GFP_NOWARN);
 }
 *cap_out = buf ? alloc_cap : 0;
 return buf;
}
static void dtfs_dedup_buf_free(unsigned char *data, size_t cap)
{
 if (!data)
  return;
 spin_lock(&dtfs_dedup_mag_lock);
 if (dtfs_dedup_mag_nr < DTFS_DEDUP_MAG_CAP) {
  dtfs_dedup_mag[dtfs_dedup_mag_nr].cap = cap;
  dtfs_dedup_mag[dtfs_dedup_mag_nr].data = data;
  dtfs_dedup_mag_nr++;
  spin_unlock(&dtfs_dedup_mag_lock);
  return;
 }
 spin_unlock(&dtfs_dedup_mag_lock);
 kvfree(data);
}
static struct dtfs_dedup_entry *dtfs_dedup_find_locked(struct dtfs_pool *pool,
                                                     u32 hash, size_t bytes)
{
 struct dtfs_dedup_entry *entry;
 list_for_each_entry(entry, &pool->dedup_buckets[hash % DTFS_DEDUP_BUCKETS], node) {
  if (entry->hash == hash && entry->len == bytes)
   return entry;
 }
 return NULL;
}
static void dtfs_dedup_evict_locked(struct dtfs_pool *pool, size_t need,
                                    struct list_head *freelist)
{
 while (pool->dedup_used + need > pool->dedup_cap &&
        !list_empty(&pool->dedup_lru)) {
  struct dtfs_dedup_entry *entry =
   list_last_entry(&pool->dedup_lru, struct dtfs_dedup_entry, lru);
  list_del(&entry->lru);
  list_del(&entry->node);
  pool->dedup_used -= min_t(u64, entry->len, pool->dedup_used);
  atomic64_inc(&pool->dedup_evictions);
  list_add_tail(&entry->lru, freelist);
 }
}
static void dtfs_dedup_free_victims(struct list_head *freelist)
{
 struct dtfs_dedup_entry *entry, *tmp;

 list_for_each_entry_safe(entry, tmp, freelist, lru) {
  list_del_init(&entry->lru);
  dtfs_dedup_buf_free(entry->data, entry->cap);
  kfree(entry);
 }
}
/* Provenance: which content the server holds at (server ino, offset) for the
 * claim that stored it.  Node-level so any mount can consult and invalidate
 * it; an entry only elides when the writing mount still holds the recorded
 * claim epoch (claim moves and ESTALE refresh bump it). */
static struct dtfs_dedup_prov *dtfs_prov_find_locked(struct dtfs_pool *pool,
                                                     u64 ino, u64 offset)
{
 struct dtfs_dedup_prov *prov;
 u32 bucket = hash_64(ino * 31 + (offset >> PAGE_SHIFT), 10) % DTFS_PROV_BUCKETS;
 hlist_for_each_entry(prov, &pool->prov_buckets[bucket], node) {
  if (prov->ino == ino && prov->offset == offset)
   return prov;
 }
 return NULL;
}
static void dtfs_prov_delete_locked(struct dtfs_pool *pool, struct dtfs_dedup_prov *prov)
{
 hlist_del(&prov->node);
 hlist_del(&prov->ino_node);
 list_del(&prov->lru);
 pool->prov_count--;
 kfree(prov);
}
static void dtfs_prov_drop_ino_locked(struct dtfs_pool *pool, u64 ino)
{
 struct dtfs_dedup_prov *prov;
 struct hlist_node *tmp;
 u32 ib = hash_64(ino, 10) % DTFS_PROV_BUCKETS;

 hlist_for_each_entry_safe(prov, tmp, &pool->prov_ino_buckets[ib], ino_node) {
  atomic64_inc(&pool->prov_scan_entries);
  if (prov->ino == ino)
   dtfs_prov_delete_locked(pool, prov);
 }
}
static void dtfs_prov_upsert_locked(struct dtfs_pool *pool, u64 ino, u64 offset,
                                    u64 claim_root, u64 epoch, u64 claim_epoch,
                                    u32 hash, u32 len)
{
 struct dtfs_dedup_prov *prov = dtfs_prov_find_locked(pool, ino, offset);
 u32 bucket = hash_64(ino * 31 + (offset >> PAGE_SHIFT), 10) % DTFS_PROV_BUCKETS;
 u32 ib = hash_64(ino, 10) % DTFS_PROV_BUCKETS;
 if (!prov) {
  if (pool->prov_count >= DTFS_PROV_MAX)
   dtfs_prov_delete_locked(pool,
    list_last_entry(&pool->prov_lru, struct dtfs_dedup_prov, lru));
  prov = kzalloc(sizeof(*prov), GFP_NOFS | __GFP_NOWARN);
  if (!prov)
   return;
  hlist_add_head(&prov->node, &pool->prov_buckets[bucket]);
  hlist_add_head(&prov->ino_node, &pool->prov_ino_buckets[ib]);
  list_add(&prov->lru, &pool->prov_lru);
  pool->prov_count++;
 } else {
  list_move(&prov->lru, &pool->prov_lru);
 }
 prov->ino = ino;
 prov->offset = offset;
 prov->claim_root = claim_root;
 prov->dedup_epoch = epoch;
 prov->claim_epoch = claim_epoch;
 prov->hash = hash;
 prov->len = len;
}
/* H4: drop every rcache entry recorded under one claim grant.  Called on an
 * epoch move (server restart / re-grant), outside rcache_lock.  Returns the
 * number of entries purged. */
static u64 dtfs_rcache_purge_epoch(struct dtfs_pool *pool, u64 epoch)
{
 struct dtfs_rcache_entry *entry, *tmp;
 u64 purged = 0;

 if (!READ_ONCE(pool->rcache_cap))
  return 0;
 mutex_lock(&pool->rcache_lock);
 list_for_each_entry_safe(entry, tmp, &pool->rcache_lru, lru) {
  /* Monotonic < epoch purge: handles multi-restart jumps and U64_MAX wrap purge. */
  if (entry->server_epoch >= epoch)
   continue;
  hlist_del(&entry->node);
  list_del(&entry->lru);
  pool->rcache_used -= min_t(u64, entry->len, pool->rcache_used);
  atomic64_inc(&pool->rcache_evictions);
  kfree(entry);
  purged++;
 }
 mutex_unlock(&pool->rcache_lock);
 return purged;
}

/* Caller must hold pool->rcache_lock; taking dedup_lock here instead lets the
 * read-cohort worker (rcache_serve/fill, rcache_lock) race a concurrent
 * delete, which has already delivered one double list_del GPF in the field. */
static void __maybe_unused dtfs_rcache_drop_ino_locked(struct dtfs_pool *pool, u64 ino)
{
 struct dtfs_rcache_entry *entry, *tmp;
 list_for_each_entry_safe(entry, tmp, &pool->rcache_lru, lru) {
  atomic64_inc(&pool->rcache_scan_entries);
  if (entry->ino == ino) {
   hlist_del(&entry->node);
   list_del(&entry->lru);
   pool->rcache_used -= min_t(u64, entry->len, pool->rcache_used);
   kfree(entry);
  }
 }
}
/* True when the frame's exact bytes are already on the server at this
 * offset for this mount's *live* claim, and the network write can be
 * skipped.  Content is verified by exact memcmp; the provenance carries the
 * claim root and dedup epoch recorded when those bytes were stored. */
static bool dtfs_dedup_elide(struct inode *inode, struct page **pages,
                             unsigned int count, u64 offset, size_t bytes,
                             u32 *hash_out, bool *hashed_out)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_pool *pool = &dtfs_pool;
 struct dtfs_dedup_prov *prov;
 struct dtfs_dedup_entry *entry;
 u64 epoch = atomic64_read(&sbi->dedup_epoch);
 u32 hash;
 bool elided = false;
 if (hashed_out)
  *hashed_out = false;
 if (!dtfs_is_single_writer(sbi) || !READ_ONCE(pool->dedup_cap))
  return false;
 hash = dtfs_pages_hash(pages, count, bytes);
 if (hash_out)
  *hash_out = hash;
 if (hashed_out)
  *hashed_out = true;
 atomic64_inc(&sbi->ev_dedup_checks);
 mutex_lock(&pool->dedup_lock);
 prov = dtfs_prov_find_locked(pool, inode->i_ino, offset);
 if (!prov || prov->hash != hash || prov->len != bytes ||
     prov->claim_root != sbi->root_ino || prov->dedup_epoch != epoch)
  goto out;
 /* H4: only the grant that stored these bytes may elide against them.
  * dedup_epoch is mount-local (every mount starts at 1), so without this
  * check two servers with root 1 would compare equal and a WRITE whose
  * content happens to match could be skipped on a server that never
  * received it (silent data loss). */
 if (prov->claim_epoch != READ_ONCE(sbi->claim_epoch)) {
  atomic64_inc(&sbi->ev_dedup_ident_mismatch);
  goto out;
 }
 entry = dtfs_dedup_find_locked(pool, hash, bytes);
 if (entry && dtfs_pages_equal(pages, count, bytes, entry->data)) {
  list_move(&entry->lru, &pool->dedup_lru);
  elided = true;
 }
out:
 mutex_unlock(&pool->dedup_lock);
 if (elided) {
  atomic64_inc(&sbi->ev_dedup_elided);
  atomic64_add(bytes, &sbi->ev_dedup_bytes);
 }
 return elided;
}
static int dtfs_pool_dedup_bucket(u32 hash) { return hash % DTFS_DEDUP_BUCKETS; }
/* Record the content just stored at (inode, offset): cache one local copy
 * (shared by every mount) and upsert the node-level provenance. */
static void dtfs_dedup_record(struct inode *inode, struct page **pages,
                              unsigned int count, u64 offset, size_t bytes,
                              u32 pre_hash, bool pre_hashed)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_pool *pool = &dtfs_pool;
 struct dtfs_dedup_entry *entry = NULL, *match;
 unsigned char *data = NULL;
 size_t data_cap = 0;
 LIST_HEAD(victims);
 u32 hash, bucket;
 bool cached = false;
 if (!dtfs_is_single_writer(sbi) || !READ_ONCE(pool->dedup_cap))
  return;
 /* A writer may touch a page while it is under sendpage (stable pages are
  * not required).  write_cache_pages cleared PG_dirty before the frame was
  * built, so any page still dirty now was modified during/after the send:
  * what we would capture is not what the server received.  Drop the stale
  * provenance for this offset (a later rewrite of the old content must not
  * elide against bytes the server may no longer hold) and the read blocks. */
 if (dtfs_pages_dirty(pages, count)) {
  struct dtfs_dedup_prov *stale;
  mutex_lock(&pool->dedup_lock);
  stale = dtfs_prov_find_locked(pool, inode->i_ino, offset);
  if (stale)
   dtfs_prov_delete_locked(pool, stale);
  mutex_unlock(&pool->dedup_lock);
  dtfs_disk_invalidate_ino(inode->i_ino);
  return;
 }
 hash = pre_hashed ? pre_hash : dtfs_pages_hash(pages, count, bytes);
 bucket = dtfs_pool_dedup_bucket(hash);
 /* Allocate outside dedup_lock: kvmalloc may enter direct reclaim. */
 if (bytes <= pool->dedup_cap) {
  entry = kzalloc(sizeof(*entry), GFP_NOFS | __GFP_NOWARN);
  data = entry ? dtfs_dedup_buf_alloc(bytes, &data_cap) : NULL;
  if (!data) {
   kfree(entry);
   entry = NULL;
  }
 }
 /* Rank 7 (A10): capture the frame OUTSIDE the node-global dedup_lock.
  * The 1 MiB copy (and the compare's kmap walk over the pages) used to run
  * under a mutex shared by every mount on the node, serialising the whole
  * frame CPU of the write lane.  The hash already ran outside; now the
  * copy does too, and the in-lock compare runs on the captured buffer.
  * The allocation-failure fallback (data == NULL) keeps the old in-lock
  * page compare. */
 if (entry && data)
  dtfs_pages_copy(pages, count, bytes, data);
 mutex_lock(&pool->dedup_lock);
 match = dtfs_dedup_find_locked(pool, hash, bytes);
 if (match && (data ? !memcmp(match->data, data, bytes) :
                      dtfs_pages_equal(pages, count, bytes, match->data))) {
  list_move(&match->lru, &pool->dedup_lru);
  atomic64_inc(&sbi->ev_dedup_shared);
  atomic64_inc(&pool->dedup_shared_hits);
  cached = true;
 } else if (entry && data) {
  /* data already carries this frame's copy (captured outside the lock). */
  dtfs_dedup_evict_locked(pool, bytes, &victims);
  entry->hash = hash;
  entry->len = bytes;
  entry->cap = data_cap;
  entry->data = data;
  INIT_LIST_HEAD(&entry->node);
  INIT_LIST_HEAD(&entry->lru);
  list_add(&entry->node, &pool->dedup_buckets[bucket]);
  list_add(&entry->lru, &pool->dedup_lru);
  pool->dedup_used += bytes;
  atomic64_inc(&sbi->ev_dedup_created);
  atomic64_inc(&pool->dedup_created);
  cached = true;
  entry = NULL;
  data = NULL;
 }
 if (cached)
  dtfs_prov_upsert_locked(pool, inode->i_ino, offset, sbi->root_ino,
                          atomic64_read(&sbi->dedup_epoch),
                          READ_ONCE(sbi->claim_epoch), hash, bytes);
 else
  dtfs_prov_drop_ino_locked(pool, inode->i_ino);
 mutex_unlock(&pool->dedup_lock);
 if (data)
  dtfs_dedup_buf_free(data, data_cap);
 kfree(entry);
 dtfs_dedup_free_victims(&victims);
 /* Rank 13: per-inode write_gen already invalidates stale rcache entries on
  * every content mutation; avoid taking rcache_lock and scanning rcache_lru on
  * every writeback frame. */
 dtfs_disk_invalidate_ino(inode->i_ino);
}
/* Truncation or any size change makes previously stored offsets unknown. */
static void dtfs_dedup_invalidate_inode(struct inode *inode)
{
 struct dtfs_pool *pool = &dtfs_pool;
 if (READ_ONCE(pool->dedup_cap)) {
  mutex_lock(&pool->dedup_lock);
  dtfs_prov_drop_ino_locked(pool, inode->i_ino);
  mutex_unlock(&pool->dedup_lock);
 }
 dtfs_disk_invalidate_ino(inode->i_ino);
}
/* Last mount gone: drop every node-level cache entry and its memory. */
static void dtfs_pool_trim_idle(void)
{
 struct dtfs_dedup_entry *entry, *etmp;
 struct dtfs_dedup_prov *prov, *ptmp;
 struct dtfs_rcache_entry *re, *rtmp;
 unsigned int bucket;
 mutex_lock(&dtfs_pool.dedup_lock);
 for (bucket = 0; bucket < DTFS_DEDUP_BUCKETS; bucket++) {
  list_for_each_entry_safe(entry, etmp, &dtfs_pool.dedup_buckets[bucket], node) {
   list_del(&entry->node);
   kvfree(entry->data);
   kfree(entry);
  }
 }
 INIT_LIST_HEAD(&dtfs_pool.dedup_lru);
 dtfs_pool.dedup_used = 0;
 list_for_each_entry_safe(prov, ptmp, &dtfs_pool.prov_lru, lru)
  dtfs_prov_delete_locked(&dtfs_pool, prov);
 mutex_unlock(&dtfs_pool.dedup_lock);
 dtfs_dedup_mag_drain();
 mutex_lock(&dtfs_pool.rcache_lock);
 list_for_each_entry_safe(re, rtmp, &dtfs_pool.rcache_lru, lru) {
  hlist_del(&re->node);
  list_del(&re->lru);
  kfree(re);
 }
 INIT_LIST_HEAD(&dtfs_pool.rcache_lru);
 dtfs_pool.rcache_used = 0;
 mutex_unlock(&dtfs_pool.rcache_lock);
}
static struct dtfs_rcache_entry *dtfs_rcache_find_locked(struct dtfs_pool *pool,
                                                        u64 ino, u64 offset)
{
 struct dtfs_rcache_entry *entry;
 u32 bucket = hash_64(ino * 131 + (offset >> PAGE_SHIFT), 10) % DTFS_PROV_BUCKETS;
 hlist_for_each_entry(entry, &pool->rcache_buckets[bucket], node) {
  if (entry->ino == ino && entry->offset == offset)
   return entry;
 }
 return NULL;
}
static void dtfs_rcache_evict_locked(struct dtfs_pool *pool, size_t need)
{
 while (pool->rcache_used + need > pool->rcache_cap &&
        !list_empty(&pool->rcache_lru)) {
  struct dtfs_rcache_entry *entry =
   list_last_entry(&pool->rcache_lru, struct dtfs_rcache_entry, lru);
  hlist_del(&entry->node);
  list_del(&entry->lru);
  pool->rcache_used -= min_t(u64, entry->len, pool->rcache_used);
  atomic64_inc(&pool->rcache_evictions);
  kfree(entry);
 }
}
/* Serve one fault read from the node-level read cache.  Only claim mounts
 * populate and serve it: the claim model is what makes client-side caches
 * authoritative, and every write through any local mount invalidates the
 * cached blocks of that inode. */
static bool dtfs_rcache_serve(struct dtfs_sb *sbi, struct dtfs_read_req *req)
{
 struct dtfs_pool *pool = &dtfs_pool;
 struct dtfs_rcache_entry *entry;
 bool hit = false;
 if (!dtfs_is_single_writer(sbi) ||
     !READ_ONCE(pool->rcache_cap) || READ_ONCE(req->abandoned))
  return false;
 mutex_lock(&pool->rcache_lock);
 entry = dtfs_rcache_find_locked(pool, req->ino, req->offset);
 if (entry && entry->wgen != req->wgen) {
  /* The inode changed after this block was cached: the entry is stale for
   * every fault enqueued after the change.  Reclaim it now. */
  hlist_del(&entry->node);
  list_del(&entry->lru);
  pool->rcache_used -= min_t(u64, entry->len, pool->rcache_used);
  atomic64_inc(&pool->rcache_evictions);
  kfree(entry);
  entry = NULL;
 }
 /* H4: a block is only valid for the claim grant it was fetched under; the
  * key (ino, offset) alone would serve another server's -- or the previous
  * server boot's -- bytes after ino reuse. */
 if (entry && entry->server_epoch == READ_ONCE(sbi->claim_epoch)) {
  dtfs_read_store(req, entry->data, entry->len);
  req->result = 0;
  list_move(&entry->lru, &pool->rcache_lru);
  atomic64_inc(&sbi->ev_rcache_hits);
  if (entry->mount_id != sbi->mount_id)
   atomic64_inc(&sbi->ev_rcache_shared);
  hit = true;
 }
 mutex_unlock(&pool->rcache_lock);
 return hit;
}
/* Cache a freshly fetched page in the node-level read cache (bounded LRU). */
static void dtfs_rcache_fill_data(struct dtfs_sb *sbi, u64 ino, u64 offset,
                                  u64 server_epoch, u64 wgen,
                                  const void *data)
{
 struct dtfs_pool *pool = &dtfs_pool;
 struct dtfs_rcache_entry *entry;
 if (!dtfs_is_single_writer(sbi) ||
     !READ_ONCE(pool->rcache_cap))
  return;
 mutex_lock(&pool->rcache_lock);
 entry = dtfs_rcache_find_locked(pool, ino, offset);
 if (!entry) {
  if (pool->rcache_used + PAGE_SIZE > pool->rcache_cap &&
      !list_empty(&pool->rcache_lru)) {
   struct dtfs_rcache_entry *victim =
    list_last_entry(&pool->rcache_lru, struct dtfs_rcache_entry, lru);
   if (victim->len == PAGE_SIZE) {
    hlist_del_init(&victim->node);
    entry = victim;
    hlist_add_head(&entry->node,
     &pool->rcache_buckets[hash_64(ino * 131 + (offset >> PAGE_SHIFT), 10) %
                           DTFS_PROV_BUCKETS]);
    atomic64_inc(&pool->rcache_evictions);
    atomic64_inc(&pool->rcache_fills);
   }
  }
  if (!entry) {
   dtfs_rcache_evict_locked(pool, PAGE_SIZE);
   if (pool->rcache_used + PAGE_SIZE > pool->rcache_cap) {
    mutex_unlock(&pool->rcache_lock);
    return;
   }
   entry = kzalloc(sizeof(*entry) + PAGE_SIZE, GFP_NOFS | __GFP_NOWARN);
   if (!entry) {
    mutex_unlock(&pool->rcache_lock);
    return;
   }
   entry->len = PAGE_SIZE;
   hlist_add_head(&entry->node,
    &pool->rcache_buckets[hash_64(ino * 131 + (offset >> PAGE_SHIFT), 10) %
                          DTFS_PROV_BUCKETS]);
   list_add(&entry->lru, &pool->rcache_lru);
   pool->rcache_used += PAGE_SIZE;
   atomic64_inc(&pool->rcache_fills);
  }
 }
 entry->ino = ino;
 entry->offset = offset;
 entry->mount_id = sbi->mount_id;
 entry->claim_root = sbi->root_ino;
 /* L2: the epoch the bytes were FETCHED under (captured at enqueue).  The
  * move between completion and fill would otherwise stamp old-generation
  * bytes with the new epoch, and the lookup's epoch check would serve
  * them. */
 entry->server_epoch = server_epoch;
 /* Same rule for the content generation: the fill carries the value the
  * read was enqueued with, never a fresh sample (a write racing this fill
  * has already invalidated the fetched bytes for every later fault). */
 entry->wgen = wgen;
 memcpy(entry->data, data, PAGE_SIZE);
 list_move(&entry->lru, &pool->rcache_lru);
 atomic64_inc(&sbi->ev_rcache_fill);
 mutex_unlock(&pool->rcache_lock);
}

static void dtfs_rcache_fill(struct dtfs_sb *sbi, struct dtfs_read_req *req)
{
 void *address;
 if (req->result || READ_ONCE(req->abandoned) || req->length != PAGE_SIZE)
  return;
 if (req->page) {
  address = kmap(req->page);
  dtfs_rcache_fill_data(sbi, req->ino, req->offset, READ_ONCE(req->epoch),
                        req->wgen, address);
  kunmap(req->page);
 } else if (req->buffer) {
  dtfs_rcache_fill_data(sbi, req->ino, req->offset, READ_ONCE(req->epoch),
                        req->wgen, req->buffer);
 }
}
/* ---- Phase 4 node-level local-disk read cache ------------------------------
 *
 * The rcache above is the node-level in-memory tier; this store is its
 * on-disk second tier in the SAME key domain (ino, page-aligned offset,
 * len).  Semantics follow prd/local-disk-cache.md (design frozen in
 * 1a8e9aa24):
 *
 *  - One namespace directory per module load, <cache_disk_path>/dtfs-cache-
 *    <pool_id>.  The namespace is never scanned at start, so entries from a
 *    previous load are physically unreachable even before they are swept;
 *    module exit and the last unmount delete what this load wrote.
 *  - One file per entry, published by rename after the full payload was
 *    written (a reader never sees a partial file) and never fsynced: clean
 *    data may be lost at any time and a cold read goes back to the server.
 *  - Capacity = min(cache_disk_bytes when nonzero, cache_disk_percent of the
 *    filesystem total) with cache_disk_min_free_bytes kept for the rest of
 *    the node.  LRU evicts clean entries; corruption (header key/length
 *    mismatch, short/oversized file, CRC with verify on) deletes the file
 *    and counts.
 *  - All file IO runs outside the index lock.  Entries carry a refcount so a
 *    serve can read its file while an invalidation removes it; the last put
 *    deletes the file.  File names embed a per-load sequence number, so a
 *    late delete of an evicted entry can never hit a newer entry for the
 *    same key.
 *  - Direct reads (file opened O_DIRECT) never consult or populate the tier.
 */
#define DTFS_DISK_SWEEP_BUDGET (10 * HZ)
#define DTFS_DISK_EXIT_BUDGET (30 * HZ)

struct dtfs_disk_job {
 struct work_struct work;
 u64 ino, offset;
 /* H4: claim grant epoch this fill was fetched under. */
 u64 server_epoch;
 u32 len;
 bool unlink;
 char name[DTFS_DISK_NAME_MAX];
 u8 data[];
};
static void dtfs_disk_job_work(struct work_struct *work);
static void dtfs_disk_fill_run(struct dtfs_disk_job *job);

static u32 dtfs_disk_bucket(u64 ino, u64 offset)
{
 return hash_64(ino * 131 + (offset >> PAGE_SHIFT), 10) % DTFS_PROV_BUCKETS;
}
static u32 dtfs_disk_ino_bucket(u64 ino)
{
 return hash_64(ino, 10) % DTFS_PROV_BUCKETS;
}
static u8 dtfs_disk_shard(u64 ino, u64 offset)
{
 return (u8)hash_64(ino ^ (offset >> PAGE_SHIFT), 8);
}
static struct dtfs_disk_entry *dtfs_disk_find_locked(struct dtfs_disk_store *st,
                                                     u64 ino, u64 offset)
{
 struct dtfs_disk_entry *entry;

 hlist_for_each_entry(entry, &st->buckets[dtfs_disk_bucket(ino, offset)], node) {
  if (entry->ino == ino && entry->offset == offset)
   return entry;
 }
 return NULL;
}
static struct dtfs_disk_entry *dtfs_disk_find_covering_locked(
 struct dtfs_disk_store *st, u64 ino, u64 offset, u32 size)
{
 struct dtfs_disk_entry *entry = dtfs_disk_find_locked(st, ino, offset);

 if (entry && entry->len >= size)
  return entry;
 hlist_for_each_entry(entry, &st->ino_buckets[dtfs_disk_ino_bucket(ino)], ino_node) {
  if (entry->ino == ino && offset >= entry->offset &&
      offset + size <= entry->offset + entry->len)
   return entry;
 }
 return NULL;
}
/* Caller holds st->lock.  Removes the index/LRU references and marks the
 * entry dead; the caller moves it to a private list and puts it outside the
 * lock so the file delete never runs under any lock. */
static void dtfs_disk_remove_locked(struct dtfs_disk_store *st,
                                    struct dtfs_disk_entry *entry)
{
 hlist_del(&entry->node);
 hlist_del(&entry->ino_node);
 list_del(&entry->lru);
 st->used -= min_t(u64, entry->len, st->used);
 if (entry->meta_charge) {
  st->meta_used -= min_t(u64, entry->meta_charge, st->meta_used);
  dtfs_pool_release(entry->meta_charge);
  entry->meta_charge = 0;
 }
 atomic64_inc(&st->evictions);
 if (atomic64_read(&st->entries) > 0)
  atomic64_dec(&st->entries);
 entry->dead = true;
}
static char *dtfs_disk_path(struct dtfs_disk_store *st, const char *name)
{
 return kasprintf(GFP_NOFS, "%s/%s", st->root_path, name);
}
static u64 dtfs_disk_fs_total(const struct kstatfs *kst)
{
 if (kst->f_bsize && kst->f_blocks > (~0ULL) / (u64)kst->f_bsize)
  return ~0ULL;
 return (u64)kst->f_blocks * (u64)kst->f_bsize;
}
static u64 dtfs_disk_fs_free(const struct kstatfs *kst)
{
 if (kst->f_bsize && kst->f_bavail > (~0ULL) / (u64)kst->f_bsize)
  return ~0ULL;
 return (u64)kst->f_bavail * (u64)kst->f_bsize;
}
static int dtfs_disk_unlink_at(const char *dir_path, const char *name)
{
 struct path parent;
 struct dentry *dentry;
 const char *slash = strchr(name, '/');
 const char *leaf = slash ? slash + 1 : name;
 char *sub_dir = NULL;
 const char *target_dir = dir_path;
 size_t nlen = strlen(leaf);
 int ret;

 if (!nlen || nlen > NAME_MAX)
  return -EINVAL;
 if (slash) {
  sub_dir = kasprintf(GFP_NOFS, "%s/%.*s", dir_path, (int)(slash - name), name);
  if (!sub_dir)
   return -ENOMEM;
  target_dir = sub_dir;
 }
 ret = kern_path(target_dir, LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &parent);
 kfree(sub_dir);
 if (ret)
  return ret;
 inode_lock_nested(d_inode(parent.dentry), I_MUTEX_PARENT);
 dentry = lookup_one_len(leaf, parent.dentry, nlen);
 if (IS_ERR(dentry)) {
  ret = PTR_ERR(dentry);
 } else {
  if (!d_really_is_positive(dentry))
   ret = -ENOENT;
  else if (d_is_dir(dentry))
   ret = -EISDIR;
  else if (d_inode(dentry)->i_nlink == 0)
   ret = -ENOENT;
  else
   ret = vfs_unlink(mnt_idmap(parent.mnt), d_inode(parent.dentry),
                    dentry, NULL);
  dput(dentry);
 }
 inode_unlock(d_inode(parent.dentry));
 path_put(&parent);
 return ret;
}
static void dtfs_disk_unlink_enqueue(const char *name)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_job *job;

 /* Invalidation runs on every buffered write/truncate/rename and may hold
  * the page lock or VFS locks; it must never wait on the cache disk.  A
  * missing worker (teardown) or a full queue leaves an unreferenced file
  * that the namespace sweep reclaims — it can never be served, because the
  * index no longer names it. */
 if (!READ_ONCE(st->running) || !st->wq ||
     atomic_read(&st->queued) >= DTFS_DISK_QUEUE_MAX) {
  atomic64_inc(&st->orphaned);
  return;
 }
 job = kzalloc(sizeof(*job), GFP_NOFS | __GFP_NOWARN);
 if (!job) {
  atomic64_inc(&st->orphaned);
  return;
 }
 job->unlink = true;
 strscpy(job->name, name, sizeof(job->name));
 INIT_WORK(&job->work, dtfs_disk_job_work);
 atomic_inc(&st->queued);
 if (queue_work(st->wq, &job->work))
  return;
 atomic_dec(&st->queued);
 kfree(job);
 atomic64_inc(&st->orphaned);
}
static void dtfs_disk_entry_put(struct dtfs_disk_entry *entry)
{
 if (!atomic_dec_and_test(&entry->refs))
  return;
 if (entry->dead)
  dtfs_disk_unlink_enqueue(entry->name);
 kfree(entry);
}
static int dtfs_disk_mkdir(const char *path)
{
 struct dentry *dentry;
 struct path parent;
 int ret;

 dentry = kern_path_create(AT_FDCWD, path, &parent, LOOKUP_DIRECTORY);
 if (IS_ERR(dentry))
  return PTR_ERR(dentry);
 ret = vfs_mkdir(mnt_idmap(parent.mnt), d_inode(parent.dentry), dentry,
                 0700);
 done_path_create(&parent, dentry);
 return ret;
}
static int dtfs_disk_rmdir(const char *path)
{
 struct path dir;
 int ret;

 ret = kern_path(path, LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &dir);
 if (ret)
  return ret;
 inode_lock_nested(d_inode(dir.dentry->d_parent), I_MUTEX_PARENT);
 ret = vfs_rmdir(mnt_idmap(dir.mnt), d_inode(dir.dentry->d_parent),
                 dir.dentry);
 inode_unlock(d_inode(dir.dentry->d_parent));
 path_put(&dir);
 return ret;
}
/* tmp+rename publication: the entry file appears atomically and readers can
 * never observe a partially written payload.  No fsync: the data is clean
 * and may be lost at any time. */
static int dtfs_disk_publish(struct dtfs_disk_store *st, const char *tmp_name,
                             const char *final_name)
{
 struct renamedata rename_data = { };
 struct dentry *new_dentry;
 struct path old_path, new_path;
 char *tmp_full, *final_full;
 int ret;

 tmp_full = dtfs_disk_path(st, tmp_name);
 final_full = dtfs_disk_path(st, final_name);
 if (!tmp_full || !final_full) {
  kfree(tmp_full);
  kfree(final_full);
  return -ENOMEM;
 }
 ret = kern_path(tmp_full, 0, &old_path);
 if (ret)
  goto out;
 new_dentry = kern_path_create(AT_FDCWD, final_full, &new_path, 0);
 if (IS_ERR(new_dentry)) {
  ret = PTR_ERR(new_dentry);
  path_put(&old_path);
  goto out;
 }
 rename_data.old_mnt_idmap = mnt_idmap(old_path.mnt);
 rename_data.old_dir = d_inode(old_path.dentry->d_parent);
 rename_data.old_dentry = old_path.dentry;
 rename_data.new_mnt_idmap = mnt_idmap(new_path.mnt);
 rename_data.new_dir = d_inode(new_path.dentry);
 rename_data.new_dentry = new_dentry;
 ret = vfs_rename(&rename_data);
 done_path_create(&new_path, new_dentry);
 path_put(&old_path);
out:
 kfree(tmp_full);
 kfree(final_full);
 return ret;
}
static int dtfs_disk_write_file(struct dtfs_disk_store *st, const char *name,
                                u64 ino, u64 offset, const void *payload,
                                u32 len)
{
 struct dtfs_disk_hdr header;
 char tmp_name[DTFS_DISK_NAME_MAX];
 struct file *file;
 char *full;
 loff_t pos = 0;
 ssize_t written;
 u64 seq;
 int ret = 0;

 const char *slash = strchr(name, '/');

 seq = atomic64_inc_return(&st->seq);
 if (slash)
  scnprintf(tmp_name, sizeof(tmp_name), "%.*s/t-%llx",
            (int)(slash - name), name, seq);
 else
  scnprintf(tmp_name, sizeof(tmp_name), "t-%llx", seq);
 full = dtfs_disk_path(st, tmp_name);
 if (!full)
  return -ENOMEM;
 file = filp_open(full, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
 if (IS_ERR(file)) {
  ret = PTR_ERR(file);
  kfree(full);
  return ret;
 }
 kfree(full);
 header.magic = cpu_to_le32(DTFS_DISK_HDR_MAGIC);
 header.len = cpu_to_le32(len);
 header.ino = cpu_to_le64(ino);
 header.offset = cpu_to_le64(offset);
 header.crc = cpu_to_le32(crc32_le(0, payload, len));
 header.reserved = 0;
 dtfs_host_bw_pace(&dtfs_pool.host_bw.disk_tat_ns,
                   &dtfs_pool.host_bw.disk_bytes, sizeof(header) + len,
                   true, false, 0);
 written = kernel_write(file, &header, sizeof(header), &pos);
 if (written != sizeof(header))
  ret = -EIO;
 else if (kernel_write(file, payload, len, &pos) != len)
  ret = -EIO;
 filp_close(file, NULL);
 if (!ret)
  ret = dtfs_disk_publish(st, tmp_name, name);
 if (ret)
  dtfs_disk_unlink_at(st->root_path, tmp_name);
 return ret;
}
static int dtfs_disk_read_file(struct dtfs_disk_store *st,
                               const struct dtfs_disk_entry *entry,
                               void *payload, bool verify)
{
 struct dtfs_disk_hdr header;
 struct file *file;
 char *full;
 loff_t pos = 0;
 ssize_t got;
 int ret = 0;

 full = dtfs_disk_path(st, entry->name);
 if (!full)
  return -ENOMEM;
 file = filp_open(full, O_RDONLY | O_NOFOLLOW, 0);
 kfree(full);
 if (IS_ERR(file))
  return PTR_ERR(file);
 if (i_size_read(file_inode(file)) != sizeof(header) + entry->len)
  ret = -EILSEQ;
 if (!ret) {
  got = kernel_read(file, &header, sizeof(header), &pos);
  if (got != sizeof(header))
   ret = -EILSEQ;
 }
 if (!ret &&
     (le32_to_cpu(header.magic) != DTFS_DISK_HDR_MAGIC ||
      le32_to_cpu(header.len) != entry->len ||
      le64_to_cpu(header.ino) != entry->ino ||
      le64_to_cpu(header.offset) != entry->offset))
  ret = -EILSEQ;
 if (!ret) {
  dtfs_host_bw_pace(&dtfs_pool.host_bw.disk_tat_ns,
                    &dtfs_pool.host_bw.disk_bytes, sizeof(header) + entry->len,
                    true, false, 0);
  got = kernel_read(file, payload, entry->len, &pos);
  if (got != entry->len)
   ret = -EILSEQ;
 }
 if (!ret && verify &&
     crc32_le(0, payload, entry->len) != le32_to_cpu(header.crc))
  ret = -EILSEQ;
 filp_close(file, NULL);
 return ret;
}
struct dtfs_disk_dirscan {
 struct dir_context ctx;
 char names[DTFS_DISK_SWEEP_BATCH][DTFS_DISK_NAME_MAX];
 unsigned int count;
};
static bool dtfs_disk_dirscan_actor(struct dir_context *ctx, const char *name,
                                    int namelen, loff_t off, u64 ino,
                                    unsigned int d_type)
{
 struct dtfs_disk_dirscan *scan =
  container_of(ctx, struct dtfs_disk_dirscan, ctx);

 if ((namelen == 1 && name[0] == '.') ||
     (namelen == 2 && name[0] == '.' && name[1] == '.'))
  return true;
 if (namelen <= 0 || namelen >= DTFS_DISK_NAME_MAX)
  return true;
 if (scan->count == DTFS_DISK_SWEEP_BATCH)
  return false;
 memcpy(scan->names[scan->count], name, namelen);
 scan->names[scan->count][namelen] = 0;
 scan->count++;
 return true;
}
/* One directory pass; returns the number of names collected (<= batch). */
static int dtfs_disk_collect_names(const char *dir_path,
                                   struct dtfs_disk_dirscan *scan)
{
 struct file *file;
 int ret;

 file = filp_open(dir_path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW, 0);
 if (IS_ERR(file))
  return PTR_ERR(file);
 scan->ctx.actor = dtfs_disk_dirscan_actor;
 scan->ctx.pos = 0;
 scan->count = 0;
 ret = iterate_dir(file, &scan->ctx);
 filp_close(file, NULL);
 if (ret < 0)
  return ret;
 return (int)scan->count;
}
/* Delete every regular file under @dir_path until the directory is empty,
 * the deadline passes or the store becomes active again.  Bounded by
 * construction: one batch per pass and a wall-clock budget. */
static void dtfs_disk_sweep_dir(struct dtfs_disk_store *st,
                                const char *dir_path, unsigned long deadline)
{
 struct dtfs_disk_dirscan *scan;
 unsigned int i;
 int found;

 scan = kmalloc(sizeof(*scan), GFP_KERNEL);
 if (!scan)
  return;
 for (;;) {
  if (atomic_read(&st->active) > 0 || time_after_eq(jiffies, deadline))
   break;
  found = dtfs_disk_collect_names(dir_path, scan);
  if (found <= 0)
   break;
  for (i = 0; i < (unsigned int)found; i++) {
   int uerr = dtfs_disk_unlink_at(dir_path, scan->names[i]);
   if (uerr == -EISDIR) {
    char *sub = kasprintf(GFP_KERNEL, "%s/%s", dir_path, scan->names[i]);
    if (sub) {
     dtfs_disk_sweep_dir(st, sub, deadline);
     (void)dtfs_disk_rmdir(sub);
     kfree(sub);
    }
   }
   if (atomic_read(&st->active) > 0 ||
       time_after_eq(jiffies, deadline))
    break;
  }
 }
 kfree(scan);
}
static bool dtfs_disk_namespace_name(const char *name)
{
 static const char prefix[] = "dtfs-cache-";
 size_t i, len = strlen(name);
 size_t plen = sizeof(prefix) - 1;

 if (len != plen + 16 || strncmp(name, prefix, plen))
  return false;
 for (i = plen; i < len; i++) {
  char c = name[i];

  if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
   return false;
 }
 return true;
}
/* Best-effort removal of namespaces left by earlier module loads (a crash or
 * power loss skips the unload path).  Only names matching our exact
 * dtfs-cache-<16 hex> pattern are touched, and never the live one. */
static void dtfs_disk_sweep_stale(const char *base_path, const char *live_name)
{
 struct dtfs_disk_dirscan *scan;
 unsigned long deadline = jiffies + DTFS_DISK_SWEEP_BUDGET;
 unsigned int i;
 int found;

 scan = kmalloc(sizeof(*scan), GFP_KERNEL);
 if (!scan)
  return;
 for (;;) {
  if (time_after_eq(jiffies, deadline))
   break;
  found = dtfs_disk_collect_names(base_path, scan);
  if (found <= 0)
   break;
  for (i = 0; i < (unsigned int)found; i++) {
   char *stale;

   if (!dtfs_disk_namespace_name(scan->names[i]) ||
       !strcmp(scan->names[i], live_name))
    continue;
   stale = kasprintf(GFP_KERNEL, "%s/%s", base_path, scan->names[i]);
   if (!stale)
    continue;
   dtfs_disk_sweep_dir(&dtfs_pool.disk, stale, deadline);
   {
    int err = dtfs_disk_rmdir(stale);

    if (err && err != -ENOENT && err != -ENOTEMPTY)
     pr_warn("dtfs: stale cache namespace %s not removed (%d)\n",
             stale, err);
   }
   kfree(stale);
  }
 }
 kfree(scan);
}
static void dtfs_disk_sweep_work(struct work_struct *work)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;

 mutex_lock(&st->lock);
 WRITE_ONCE(st->sweep_scheduled, false);
 if (!st->running) {
  mutex_unlock(&st->lock);
  return;
 }
 mutex_unlock(&st->lock);
 dtfs_disk_sweep_dir(st, st->root_path, jiffies + DTFS_DISK_SWEEP_BUDGET);
}
static void dtfs_disk_schedule_sweep(void)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;

 mutex_lock(&st->lock);
 if (st->running && !st->sweep_scheduled) {
  st->sweep_scheduled = true;
  queue_work(system_unbound_wq, &st->sweep_work);
 }
 mutex_unlock(&st->lock);
}
/* Drop every node-level disk entry (the files are deleted asynchronously).
 * Called when the last mount leaves: rcache memory is dropped at the same
 * point and a later mount must not inherit bytes from a previous claim. */
static void dtfs_disk_store_idle(void)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry, *tmp;
 LIST_HEAD(dropped);

 mutex_lock(&st->lock);
 if (!st->running) {
  mutex_unlock(&st->lock);
  return;
 }
 list_for_each_entry_safe(entry, tmp, &st->lru, lru) {
  dtfs_disk_remove_locked(st, entry);
  list_add_tail(&entry->lru, &dropped);
 }
 st->used = 0;
 mutex_unlock(&st->lock);
 list_for_each_entry_safe(entry, tmp, &dropped, lru) {
  list_del_init(&entry->lru);
  dtfs_disk_entry_put(entry);
 }
 dtfs_disk_schedule_sweep();
}
static void dtfs_disk_entry_free_uncounted(struct dtfs_disk_entry *entry)
{
 dtfs_disk_unlink_at(dtfs_pool.disk.root_path, entry->name);
 kfree(entry);
}
/* Module unload: no mount can reference the store (kill_sb quiesced every
 * worker), so flush, clear and remove the namespace synchronously. */
static void dtfs_disk_store_exit(void)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry, *tmp;
 struct workqueue_struct *wq, *rwq;
 LIST_HEAD(dropped);

 cancel_work_sync(&st->sweep_work);
 mutex_lock(&st->lock);
 if (!st->running) {
  mutex_unlock(&st->lock);
  return;
 }
 st->running = false;
 wq = st->wq;
 st->wq = NULL;
 rwq = st->read_wq;
 st->read_wq = NULL;
 list_for_each_entry_safe(entry, tmp, &st->lru, lru) {
  dtfs_disk_remove_locked(st, entry);
  list_add_tail(&entry->lru, &dropped);
 }
 st->used = 0;
 mutex_unlock(&st->lock);
 if (rwq) {
  /* Bounded-wait readers may have abandoned their job: drain them before
   * the entries are freed (each pending job still holds an entry ref). */
  flush_workqueue(rwq);
  destroy_workqueue(rwq);
 }
 if (wq) {
  flush_workqueue(wq);
  destroy_workqueue(wq);
 }
 list_for_each_entry_safe(entry, tmp, &dropped, lru) {
  list_del_init(&entry->lru);
  WARN_ON(atomic_read(&entry->refs) != 1);
  dtfs_disk_entry_free_uncounted(entry);
 }
 dtfs_disk_sweep_dir(st, st->root_path, jiffies + DTFS_DISK_EXIT_BUDGET);
 if (dtfs_disk_rmdir(st->root_path))
  pr_warn("dtfs: cache disk namespace %s left behind (sweep budget exhausted)\n",
          st->root_path);
 pr_info("dtfs: cache disk store stopped (namespace %s)\n", st->root_path);
 path_put(&st->root);
 st->root_path[0] = 0;
 kfree(st->base_path);
 st->base_path = NULL;
}
/* Bind (or re-use) the node store for one mount.  The first enabling mount
 * fixes path/capacity/min_free/block for the module load; a later mount may
 * only confirm the same values (verify stays per mount).  A mismatch is
 * EINVAL: silently sharing a differently-sized tier would break both
 * callers' assumptions. */
static int dtfs_disk_store_start(struct dtfs_sb *sbi)
{
 struct dtfs_cdisk_config *want = &sbi->cache_disk;
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct kstatfs kst;
 struct path base;
 char namespace[32];
 char *full = NULL;
 u64 capacity;
 int ret;

 if (!want->enabled)
  return 0;
 if (!want->path)
  return -EINVAL;
 ret = kern_path(want->path, LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &base);
 if (ret) {
  pr_err("dtfs: cache_disk_path %s is not a usable directory (%d)\n",
         want->path, ret);
  return ret;
 }
 ret = vfs_statfs(&base, &kst);
 if (ret) {
  path_put(&base);
  return ret;
 }
 scnprintf(namespace, sizeof(namespace), "dtfs-cache-%016llx",
           st->pool_id);
 full = kasprintf(GFP_KERNEL, "%s/%s", want->path, namespace);
 if (!full) {
  path_put(&base);
  return -ENOMEM;
 }
 mutex_lock(&st->lock);
 if (st->running) {
  bool same = st->base_path && !strcmp(st->base_path, want->path) &&
              st->bytes == want->bytes && st->percent == want->percent &&
              st->min_free == want->min_free_bytes &&
              st->block_bytes == want->block_bytes;

  mutex_unlock(&st->lock);
  path_put(&base);
  kfree(full);
  if (!same) {
   pr_err("dtfs: node cache disk store is already bound to a different path/capacity\n");
   return -EINVAL;
  }
  atomic_inc(&st->active);
  sbi->cache_disk_joined = true;
  return 0;
 }
 capacity = dtfs_cdisk_effective_capacity(dtfs_disk_fs_total(&kst),
                                          want->bytes, want->percent);
 if (capacity < want->block_bytes) {
  mutex_unlock(&st->lock);
  path_put(&base);
  kfree(full);
  pr_err("dtfs: cache disk capacity %llu is below one %llu byte entry\n",
         capacity, want->block_bytes);
  return -EINVAL;
 }
 if (strlen(full) >= DTFS_CDISK_PATH_MAX) {
  mutex_unlock(&st->lock);
  path_put(&base);
  kfree(full);
  return -EINVAL;
 }
 ret = dtfs_disk_mkdir(full);
 if (ret && ret != -EEXIST) {
  mutex_unlock(&st->lock);
  path_put(&base);
  kfree(full);
  pr_err("dtfs: cache disk namespace %s not created (%d)\n", full, ret);
  return ret;
 }
 /* v0.3: pre-create 00..ff shard directories to prevent flat-dir explosion. */
 {
  unsigned int sh;

  for (sh = 0; sh < DTFS_DISK_SHARDS; sh++) {
   char *sh_path = kasprintf(GFP_KERNEL, "%s/%02x", full, sh);

   if (!sh_path)
    break;
   (void)dtfs_disk_mkdir(sh_path);
   kfree(sh_path);
  }
 }
 ret = kern_path(full, LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS, &st->root);
 if (ret) {
  mutex_unlock(&st->lock);
  path_put(&base);
  kfree(full);
  return ret;
 }
 strscpy(st->root_path, full, sizeof(st->root_path));
 st->base_path = kstrdup(want->path, GFP_KERNEL);
 st->wq = alloc_workqueue("dtfs_cached", WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
 /* GAP-G7: hit reads never run on the caller's read worker; a stuck disk
  * IO occupies one of these workers, not the user read path. */
 st->read_wq = alloc_workqueue("dtfs_cached_ro",
                               WQ_UNBOUND | WQ_MEM_RECLAIM, 4);
 atomic_set(&st->gate_bypassed, 0);
 atomic_set(&st->slow_streak, 0);
 WRITE_ONCE(st->probe_after, jiffies);
 if (!st->base_path || !st->wq || !st->read_wq) {
  if (st->read_wq)
   destroy_workqueue(st->read_wq);
  st->read_wq = NULL;
  if (st->wq)
   destroy_workqueue(st->wq);
  st->wq = NULL;
  kfree(st->base_path);
  st->base_path = NULL;
  path_put(&st->root);
  memset(st->root_path, 0, sizeof(st->root_path));
  mutex_unlock(&st->lock);
  path_put(&base);
  /* Leave no empty namespace behind when it can be removed. */
  {
   int err = dtfs_disk_rmdir(full);

   if (err && err != -ENOENT)
    pr_warn("dtfs: empty cache namespace %s not removed (%d)\n", full,
            err);
  }
  kfree(full);
  return -ENOMEM;
 }
 st->bytes = want->bytes;
 st->percent = want->percent;
 st->min_free = want->min_free_bytes;
 st->block_bytes = want->block_bytes;
 st->capacity = capacity;
 st->used = 0;
 st->sweep_scheduled = false;
 atomic_set(&st->queued, 0);
 atomic64_set(&st->entries, 0);
 st->running = true;
 mutex_unlock(&st->lock);
 pr_info("dtfs: cache disk namespace %s capacity=%llu min_free=%llu block=%llu\n",
         full, capacity, st->min_free, st->block_bytes);
 dtfs_disk_sweep_stale(want->path, namespace);
 atomic_inc(&st->active);
 sbi->cache_disk_joined = true;
 path_put(&base);
 kfree(full);
 return 0;
}
/* Called with no locks after removing the entry from the index. */
static void dtfs_disk_drop_listed(struct list_head *dropped)
{
 struct dtfs_disk_entry *entry, *tmp;

 list_for_each_entry_safe(entry, tmp, dropped, lru) {
  list_del_init(&entry->lru);
  dtfs_disk_entry_put(entry);
 }
}
static void dtfs_disk_invalidate_block(u64 ino, u64 offset)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry;
 struct hlist_node *tmp;
 LIST_HEAD(dropped);

 if (!READ_ONCE(st->running))
  return;
 mutex_lock(&st->lock);
 hlist_for_each_entry_safe(entry, tmp, &st->ino_buckets[dtfs_disk_ino_bucket(ino)], ino_node) {
  if (entry->ino != ino)
   continue;
  if (offset + PAGE_SIZE <= entry->offset || offset >= entry->offset + entry->len)
   continue;
  dtfs_disk_remove_locked(st, entry);
  list_add_tail(&entry->lru, &dropped);
 }
 mutex_unlock(&st->lock);
 dtfs_disk_drop_listed(&dropped);
}
static void dtfs_disk_invalidate_ino(u64 ino)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry;
 struct hlist_node *tmp;
 LIST_HEAD(dropped);

 if (!READ_ONCE(st->running))
  return;
 /* v0.3: O(k) per-inode invalidation via ino_buckets instead of O(N) LRU scan. */
 mutex_lock(&st->lock);
 hlist_for_each_entry_safe(entry, tmp, &st->ino_buckets[dtfs_disk_ino_bucket(ino)], ino_node) {
  if (entry->ino != ino)
   continue;
  dtfs_disk_remove_locked(st, entry);
  list_add_tail(&entry->lru, &dropped);
 }
 mutex_unlock(&st->lock);
 dtfs_disk_drop_listed(&dropped);
}

/* H4/v0.3: monotonic < epoch purge across multi-restart epoch jumps and wraparound. */
static u64 dtfs_disk_purge_epoch(u64 epoch)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry, *tmp;
 LIST_HEAD(dropped);
 u64 purged = 0;

 if (!READ_ONCE(st->running))
  return 0;
 mutex_lock(&st->lock);
 list_for_each_entry_safe(entry, tmp, &st->lru, lru) {
  if (entry->server_epoch >= epoch)
   continue;
  dtfs_disk_remove_locked(st, entry);
  list_add_tail(&entry->lru, &dropped);
  purged++;
 }
 mutex_unlock(&st->lock);
 dtfs_disk_drop_listed(&dropped);
 return purged;
}

static bool dtfs_epoch_invalidate_pages(struct dtfs_sb *sbi)
{
 struct super_block *sb = sbi->sb;
 struct inode *batch[64];
 struct inode *inode;
 unsigned long deadline;
 unsigned long cursor = 0;
 unsigned int i, count;
 u64 pages = 0;
 unsigned int wb_skipped = 0;
 bool cleared = false;
 u64 cur_epoch;

 if (!sb)
  return false;
 cur_epoch = READ_ONCE(sbi->claim_epoch);
 deadline = jiffies + msecs_to_jiffies(5000);
 /* v0.3: monotonic < cur_epoch cursor sweep over sbi->live_inodes xarray
  * under RCU with cond_resched() every 64 inodes (zero O(N^2) soft-lockups). */
 for (;;) {
  bool reached_end = true;

  count = 0;
  rcu_read_lock();
  xa_for_each_start(&sbi->live_inodes, cursor, inode, cursor) {
   if (count == ARRAY_SIZE(batch)) {
    reached_end = false;
    break;
   }
   if (READ_ONCE(inode->i_state) & (I_FREEING | I_WILL_FREE | I_NEW))
    continue;
   if (!READ_ONCE(inode->i_mapping->nrpages))
    continue;
   if (READ_ONCE(DTFS_I(inode)->epoch) >= cur_epoch)
    continue;
   if (!igrab(inode))
    continue;
   batch[count++] = inode;
  }
  rcu_read_unlock();
  if (!count) {
   if (reached_end)
    cleared = true;
   break;
  }
  for (i = 0; i < count; i++) {
   struct inode *bi = batch[i];

   if (mapping_tagged(bi->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
    invalidate_mapping_pages(bi->i_mapping, 0, -1);
    wb_skipped++;
    iput(bi);
    continue;
   }
   pages += bi->i_mapping->nrpages;
   down_write(&bi->i_mapping->invalidate_lock);
   truncate_inode_pages(bi->i_mapping, 0);
   up_write(&bi->i_mapping->invalidate_lock);
   iput(bi);
  }
  cond_resched();
  if (reached_end) {
   cleared = (wb_skipped == 0);
   break;
  }
  if (time_after_eq(jiffies, deadline))
   break;
 }
 if (pages)
  atomic64_add(pages, &sbi->ev_epoch_page_inval);
 if (wb_skipped)
  atomic64_inc(&sbi->ev_epoch_inval_deferred);
 if (!cleared && !wb_skipped) {
  atomic64_inc(&sbi->ev_epoch_inval_budget);
  pr_warn_ratelimited("dtfs: epoch page invalidation hit its 5000ms pass budget with %llu pages dropped so far; the sweep will retry\n",
                      pages);
 }
 return wb_skipped > 0 || !cleared;
}
/* Serve one rcache miss from the disk tier.  The index lock is only held to
 * take the entry reference; the file read runs outside it. */
/* GAP-G7: a disk-tier hit read is executed on the store's read workqueue;
 * the calling read worker only waits a bounded deadline here and otherwise
 * falls back to the network immediately.  The job owns its entry reference
 * and buffer; a waiter that timed out releases its reference and the worker
 * (last put) frees everything. */
struct dtfs_disk_read_job {
 struct work_struct work;
 struct dtfs_disk_entry *entry;
 void *buffer;
 u32 len;
 bool verify;
 int ret;
 struct completion done;
 atomic_t refs; /* worker + waiter; the last put frees the job */
};

static void dtfs_disk_read_put(struct dtfs_disk_read_job *job)
{
 if (!atomic_dec_and_test(&job->refs))
  return;
 kvfree(job->buffer);
 dtfs_disk_entry_put(job->entry);
 kfree(job);
}

static void dtfs_disk_read_work(struct work_struct *work)
{
 struct dtfs_disk_read_job *job =
  container_of(work, struct dtfs_disk_read_job, work);

 job->ret = dtfs_disk_read_file(&dtfs_pool.disk, job->entry, job->buffer,
                                job->verify);
 complete(&job->done);
 dtfs_disk_read_put(job);
}

static void dtfs_disk_gate_enter(struct dtfs_disk_store *st)
{
 if (atomic_cmpxchg(&st->gate_bypassed, 0, 1) == 0)
  pr_info_ratelimited("dtfs: cache disk gate: bypassed after %u slow reads\n",
                      DTFS_DISK_SLOW_LIMIT);
}

static void dtfs_disk_gate_recover(struct dtfs_disk_store *st)
{
 if (atomic_cmpxchg(&st->gate_bypassed, 1, 0) == 1) {
  atomic_set(&st->slow_streak, 0);
  atomic64_inc(&st->gate_recovered);
  pr_info_ratelimited("dtfs: cache disk gate: recovered\n");
 }
}

static bool dtfs_disk_serve(struct dtfs_sb *sbi, struct dtfs_read_req *req)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry;
 struct dtfs_disk_read_job *job;
 unsigned int deadline_ms = READ_ONCE(dtfs_cache_disk_deadline_ms);
 unsigned long left;
 bool hit = false, probe = false;
 int ret;

 if (!sbi->cache_disk.enabled || !dtfs_is_single_writer(sbi) ||
     !READ_ONCE(st->running))
  return false;
 if (req->no_disk) {
  atomic64_inc(&st->direct_bypassed);
  return false;
 }
 if (req->size != PAGE_SIZE || !READ_ONCE(st->read_wq))
  return false;
 if (atomic_read(&st->gate_bypassed)) {
  if (time_before(jiffies, READ_ONCE(st->probe_after))) {
   atomic64_inc(&st->gate_bypass);
   return false;
  }
  probe = true; /* one bounded read probes the disk per interval */
 }
 mutex_lock(&st->lock);
 if (!st->running || !st->read_wq) {
  mutex_unlock(&st->lock);
  return false;
 }
 entry = dtfs_disk_find_covering_locked(st, req->ino, req->offset, req->size);
 /* H4: same grant identity rule as the memory tier. */
 if (entry && entry->server_epoch != READ_ONCE(sbi->claim_epoch))
  entry = NULL;
 if (entry) {
  atomic_inc(&entry->refs);
  list_move(&entry->lru, &st->lru);
 }
 if (!entry) {
  mutex_unlock(&st->lock);
  atomic64_inc(&st->misses);
  return false;
 }
 job = kmalloc(sizeof(*job), GFP_NOFS | __GFP_NOWARN);
 if (!job) {
  mutex_unlock(&st->lock);
  atomic64_inc(&st->misses);
  dtfs_disk_entry_put(entry);
  return false;
 }
 job->buffer = kvmalloc(entry->len, GFP_NOFS | __GFP_NOWARN);
 if (!job->buffer) {
  kfree(job);
  mutex_unlock(&st->lock);
  atomic64_inc(&st->misses);
  dtfs_disk_entry_put(entry);
  return false;
 }
 job->entry = entry;
 job->len = entry->len;
 job->verify = sbi->cache_disk.verify;
 job->ret = -EIO;
 atomic_set(&job->refs, 2);
 init_completion(&job->done);
 INIT_WORK(&job->work, dtfs_disk_read_work);
 if (!queue_work(st->read_wq, &job->work)) {
  mutex_unlock(&st->lock);
  atomic64_inc(&st->misses);
  kvfree(job->buffer);
  dtfs_disk_entry_put(entry);
  kfree(job);
  return false;
 }
 mutex_unlock(&st->lock);
 /* B10 w16: the hit read always runs under a bound.  The historical
  * deadline_ms=0 ("wait until the disk answers") was one uninterruptible
  * wait_for_completion() -- exactly the D-state wedge the read path must
  * never have; cap it at the transport budget and keep the wait killable
  * (a fatal signal falls back to the wire like a timeout). */
 left = wait_for_completion_killable_timeout(
   &job->done,
   deadline_ms ? msecs_to_jiffies(deadline_ms)
               : (unsigned long)DTFS_TIMEOUT);
 if (left < 0)
  left = 0;
 if (!left) {
  /* Bounded bypass: the worker keeps the job alive and finishes (or keeps
   * blocking) on the disk tier; this read proceeds on the network. */
  atomic64_inc(&st->read_timeouts);
  WRITE_ONCE(st->probe_after,
             jiffies + msecs_to_jiffies(DTFS_DISK_PROBE_MS));
  if (atomic_inc_return(&st->slow_streak) >= DTFS_DISK_SLOW_LIMIT)
   dtfs_disk_gate_enter(st);
  atomic64_inc(&st->misses);
  dtfs_disk_read_put(job);
  return false;
 }
 ret = job->ret;
 if (!ret) {
  u64 slice_off = req->offset - job->entry->offset;

  dtfs_read_store(req, (const u8 *)job->buffer + slice_off, req->size);
  req->result = 0;
  dtfs_rcache_fill(sbi, req);
  atomic64_inc(&st->hits);
  hit = true;
  atomic_set(&st->slow_streak, 0);
  if (probe)
   dtfs_disk_gate_recover(st);
 } else if (ret == -EILSEQ) {
  atomic64_inc(&st->corrupt);
  atomic64_inc(&st->misses);
  dtfs_disk_invalidate_block(req->ino, req->offset);
 } else {
  atomic64_inc(&st->bypassed_error);
  atomic64_inc(&st->misses);
 }
 /* A probe that completed but failed keeps the gate bypassed and waits for
  * the next probe interval instead of hammering the disk. */
 if (probe && !hit)
  WRITE_ONCE(st->probe_after,
             jiffies + msecs_to_jiffies(DTFS_DISK_PROBE_MS));
 dtfs_disk_read_put(job);
 return hit;
}
/* Admission + publication on the single-threaded store worker.  File IO and
 * statfs run outside the index lock; every failure degrades to a bypass. */
static void dtfs_disk_fill_run(struct dtfs_disk_job *job)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_entry *entry = NULL, *victim;
 struct kstatfs kst;
 char name[DTFS_DISK_NAME_MAX];
 LIST_HEAD(dropped);
 u64 free_bytes;
 bool admitted = false;
 int ret;

 if (!READ_ONCE(st->running))
  return;
 ret = vfs_statfs(&st->root, &kst);
 if (ret) {
  atomic64_inc(&st->bypassed_error);
  return;
 }
 free_bytes = dtfs_disk_fs_free(&kst);
 mutex_lock(&st->lock);
 if (!st->running) {
  mutex_unlock(&st->lock);
  return;
 }
 while ((!dtfs_cdisk_fits(st->used, st->capacity, job->len) ||
         (st->meta_cap && st->meta_used + roundup_pow_of_two(sizeof(*entry)) > st->meta_cap)) &&
        !list_empty(&st->lru)) {
  victim = list_last_entry(&st->lru, struct dtfs_disk_entry, lru);
  dtfs_disk_remove_locked(st, victim);
  list_add_tail(&victim->lru, &dropped);
 }
 if (!dtfs_cdisk_fits(st->used, st->capacity, job->len) ||
     !dtfs_cdisk_min_free_ok(free_bytes, st->min_free, job->len) ||
     (st->meta_cap && st->meta_used + roundup_pow_of_two(sizeof(*entry)) > st->meta_cap)) {
  atomic64_inc(&st->bypassed_full);
  mutex_unlock(&st->lock);
  dtfs_disk_drop_listed(&dropped);
  return;
 }
 st->used += job->len;
 admitted = true;
 mutex_unlock(&st->lock);
 dtfs_disk_drop_listed(&dropped);
 if (!admitted)
  return;
 scnprintf(name, sizeof(name), "%02x/e-%llx-%llx-%x-%llx",
           dtfs_disk_shard(job->ino, job->offset),
           job->ino, job->offset, job->len, atomic64_inc_return(&st->seq));
 ret = dtfs_disk_write_file(st, name, job->ino, job->offset, job->data,
                            job->len);
 if (!ret)
  entry = kzalloc(sizeof(*entry), GFP_NOFS | __GFP_NOWARN);
 if (ret || !entry) {
  pr_info_ratelimited("dtfs: cache disk fill failed ret=%d name=%s\n",
                      ret, name);
  atomic64_inc(&st->fill_errors);
  mutex_lock(&st->lock);
  st->used -= min_t(u64, job->len, st->used);
  mutex_unlock(&st->lock);
  if (!ret)
   dtfs_disk_unlink_at(st->root_path, name);
  return;
 }
 entry->ino = job->ino;
 entry->offset = job->offset;
 entry->server_epoch = job->server_epoch;
 entry->len = job->len;
 entry->meta_charge = roundup_pow_of_two(sizeof(*entry));
 if (dtfs_pool_reserve_floor(entry->meta_charge, 0))
  entry->meta_charge = 0;
 strscpy(entry->name, name, sizeof(entry->name));
 atomic_set(&entry->refs, 1);
 mutex_lock(&st->lock);
 if (!st->running || dtfs_disk_find_locked(st, entry->ino, entry->offset)) {
  st->used -= min_t(u64, entry->len, st->used);
  if (entry->meta_charge) {
   dtfs_pool_release(entry->meta_charge);
   entry->meta_charge = 0;
  }
  mutex_unlock(&st->lock);
  entry->dead = true;
  dtfs_disk_entry_put(entry);
  return;
 }
 st->meta_used += entry->meta_charge;
 hlist_add_head(&entry->node, &st->buckets[dtfs_disk_bucket(entry->ino,
                                                            entry->offset)]);
 hlist_add_head(&entry->ino_node, &st->ino_buckets[dtfs_disk_ino_bucket(entry->ino)]);
 list_add(&entry->lru, &st->lru);
 atomic64_inc(&st->entries);
 atomic64_inc(&st->fills);
 mutex_unlock(&st->lock);
}
static void dtfs_disk_fill_data_len(struct dtfs_sb *sbi, u64 ino, u64 offset,
                                    u64 server_epoch, const void *data, u32 len)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 struct dtfs_disk_job *job;

 if (!sbi->cache_disk.enabled || !dtfs_is_single_writer(sbi) ||
     !READ_ONCE(st->running) || !len || len > st->block_bytes)
  return;
 if (atomic_read(&st->gate_bypassed)) {
  atomic64_inc(&st->fill_dropped);
  return;
 }
 if (!st->wq || atomic_read(&st->queued) >= DTFS_DISK_QUEUE_MAX) {
  atomic64_inc(&st->fill_dropped);
  return;
 }
 job = kvmalloc(sizeof(*job) + len, GFP_NOFS | __GFP_NOWARN);
 if (!job) {
  atomic64_inc(&st->fill_dropped);
  return;
 }
 job->ino = ino;
 job->offset = offset;
 job->server_epoch = server_epoch;
 job->len = len;
 job->unlink = false;
 memcpy(job->data, data, len);
 INIT_WORK(&job->work, dtfs_disk_job_work);
 atomic_inc(&st->queued);
 if (!queue_work(st->wq, &job->work)) {
  atomic_dec(&st->queued);
  kvfree(job);
  atomic64_inc(&st->fill_dropped);
 }
}
static void dtfs_disk_fill_data(struct dtfs_sb *sbi, u64 ino, u64 offset,
                                u64 server_epoch, const void *data)
{
 dtfs_disk_fill_data_len(sbi, ino, offset, server_epoch, data, PAGE_SIZE);
}

static void dtfs_disk_fill(struct dtfs_sb *sbi, struct dtfs_read_req *req)
{
 struct dtfs_disk_store *st = &dtfs_pool.disk;
 void *address;

 if (!sbi->cache_disk.enabled || !dtfs_is_single_writer(sbi) ||
     !READ_ONCE(st->running) ||
     READ_ONCE(req->abandoned) || req->result)
  return;
 if (req->no_disk)
  return; /* already counted when the serve lookup skipped it */
 if (req->size != PAGE_SIZE || req->length != PAGE_SIZE ||
     req->size > st->block_bytes)
  return;
 if (req->page) {
  address = kmap(req->page);
  dtfs_disk_fill_data(sbi, req->ino, req->offset, READ_ONCE(req->epoch),
                      address);
  kunmap(req->page);
 } else if (req->buffer) {
  dtfs_disk_fill_data(sbi, req->ino, req->offset, READ_ONCE(req->epoch),
                      req->buffer);
 }
}
static void dtfs_disk_job_work(struct work_struct *work)
{
 struct dtfs_disk_job *job = container_of(work, struct dtfs_disk_job, work);
 struct dtfs_disk_store *st = &dtfs_pool.disk;

 atomic_dec(&st->queued);
 if (job->unlink)
  dtfs_disk_unlink_at(st->root_path, job->name);
 else
  dtfs_disk_fill_run(job);
 kvfree(job);
}
/* A WRITE/OPEN that reports ENOENT for an inode whose last link is already
 * gone means the server reaped it (the client closed every handle, or an
 * unlink-while-open workload outlived the link).  The data is unreachable by
 * any path, so the frame is dropped quietly: no mapping error, no endless
 * retry.  A linked inode must never vanish, so ENOENT is still surfaced. */
static bool dtfs_wb_inode_gone(struct inode *inode, int ret)
{
 if (ret != -ENOENT || inode->i_nlink != 0)
  return false;
 atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_gone);
 dtfs_dedup_invalidate_inode(inode);
 return true;
}
/* W2 census: record one acknowledged writeback frame's payload geometry. */
static void dtfs_wb_note_frame(struct dtfs_sb *sbi, size_t bytes)
{
 if (bytes > atomic64_read(&sbi->ev_wb_frame_max_bytes))
  atomic64_set(&sbi->ev_wb_frame_max_bytes, bytes);
 if (bytes > DTFS_MAX_PAYLOAD)
  atomic64_inc(&sbi->ev_wb_frame_big);
}
static int dtfs_submit_frame(struct inode *inode, struct dtfs_wb_ctx *ctx)
{
 struct dtfs_wb_run *run = &ctx->runs[0];
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 int ret;
 /* G11 W2 send-order rule: a staged (older) batch of this inode owns the
  * inode's upload order until the drain lane finishes it.  Fresh frames are
  * deferred (all pages redirtied, retryable) so the server can never apply
  * newer bytes before the staged bytes they supersede. */
 if (dtfs_stage_order_blocked(inode)) {
  atomic64_inc(&sbi->stage.order_defers);
  if (!dtfs_inode_dying(inode)) {
   unsigned int i;
   struct dtfs_inode *bdi = DTFS_I(inode);

   atomic_inc(&bdi->stage_no_cancel);
   for (i = 0; i < ctx->count; i++)
    set_page_dirty(ctx->pages[i]);
   atomic_dec(&bdi->stage_no_cancel);
  }
  return -EAGAIN;
 }
 /* D4: once the umount drain bound has passed, stop spending one RPC
  * deadline per frame -- the barrier would otherwise overrun its bound by
  * frames x RPC timeout (the field shape had 26,806 dirty inodes).  The
  * pages stay dirty; the barrier gives up at its check and eviction
  * clears them under the UNSAFE latch. */
 if (READ_ONCE(sbi->drain_deadline) &&
     time_after_eq(jiffies, READ_ONCE(sbi->drain_deadline)))
  return -EBUSY;
 /* W2: the frame was collected under a ceiling that the live grant no
  * longer covers -- a reconnect landed on a server without
  * DTFS_CAP_WRITE_FRAME_4M.  Never put the unnegotiated larger frame on
  * the wire: keep the whole frame dirty (the -EAGAIN contract of
  * dtfs_wb_finish) and let the next collection use the smaller geometry. */
 {
  size_t frame_cap = dtfs_wb_frame_max(sbi);

  if (ctx->run_count > 1 && !sbi->has_data_channel &&
      frame_cap > DTFS_MAX_PAYLOAD)
   frame_cap = DTFS_MAX_PAYLOAD;
  if (ctx->payload + dtfs_run_overhead(ctx->run_count) > frame_cap) {
   atomic64_inc(&sbi->ev_wb_frame_shrink);
   if (!dtfs_inode_dying(inode)) {
    unsigned int i;
    struct dtfs_inode *bdi = DTFS_I(inode);

    atomic_inc(&bdi->stage_no_cancel);
    for (i = 0; i < ctx->count; i++)
     set_page_dirty(ctx->pages[i]);
    atomic_dec(&bdi->stage_no_cancel);
   }
   return -EAGAIN;
  }
 }
 if (ctx->run_count == 1) {
  u64 offset = (u64)run->start << PAGE_SHIFT;
  u32 dhash = 0;
  bool dhashed = false;
  if (dtfs_dedup_elide(inode, &ctx->pages[run->first], run->pages,
                       offset, run->bytes, &dhash, &dhashed))
   return 0;
  ret = dtfs_submit_pages(inode, &ctx->pages[run->first], run->pages,
                          run->start, run->bytes);
  if (dtfs_wb_inode_gone(inode, ret))
   return 0;
  if (!ret)
   dtfs_dedup_record(inode, &ctx->pages[run->first], run->pages,
                     offset, run->bytes, dhash, dhashed);
  else {
   if (dtfs_wb_retryable(ret))
    /* The frame can span several extents and the server may have applied
     * a prefix before failing: whatever the dedup slots claim the server
     * holds is now unreliable.  Same rule the batch path applies. */
    dtfs_dedup_invalidate_inode(inode);
   if (ret == -EAGAIN) {
    /* dtfs_wb_finish() treats -EAGAIN as "submit already re-dirtied the
     * failed runs" -- true for the batch path, not for this single-run
     * one: without this the pages go clean although no frame was sent. */
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_eagain_single);
    if (!dtfs_inode_dying(inode)) {
     unsigned int i;

     for (i = 0; i < run->pages; i++)
      set_page_dirty(ctx->pages[run->first + i]);
    }
   }
  }
  if (!ret)
   dtfs_wb_note_frame(sbi, ctx->payload);
  return ret;
 }
 {
  unsigned int i;
  int ret = dtfs_submit_batch_frame(inode, ctx);

  /* Batch frames bypass the content cache; whichever items the server
   * applied make recorded slots for this inode unreliable. */
  dtfs_dedup_invalidate_inode(inode);
  if (dtfs_wb_inode_gone(inode, ret))
   return 0;
  if (ret == -EAGAIN && !atomic_read(&DTFS_I(inode)->stage_self)) {
   /* dtfs_wb_finish()'s -EAGAIN contract says "submit already re-dirtied
    * the failed runs".  That holds for per-item failures in
    * dtfs_submit_batch_frame(), but NOT when the frame failed before any
    * item was sent (handle OPEN, rate admission, slot admission, transport
    * error): nothing was re-dirtied there, and write_cache_pages() had
    * already cleared the pages' dirty bits -- they would go clean without
    * ever reaching the server (VM batchloss: the parked frame's pages read
    * back as zeros).  Re-dirty the whole frame exactly like the single-run
    * path above; re-sending an already-applied item is idempotent. */
   atomic64_inc(&sbi->ev_wb_eagain_batch);
   if (!dtfs_inode_dying(inode)) {
    for (i = 0; i < ctx->count; i++)
     set_page_dirty(ctx->pages[i]);
   }
  }
  if (!ret)
   dtfs_wb_note_frame(sbi, ctx->payload);
  return ret;
 }
}
struct dtfs_wb_job {
 struct work_struct work;
 struct inode *inode;
 struct dtfs_sb *sbi;
 struct dtfs_wb_ctx ctx;
};
static void dtfs_wb_finish(struct inode *inode, struct dtfs_wb_ctx *ctx, int ret)
{
 unsigned int count = ctx->count, i;
 ctx->count = 0;
 ctx->run_count = 0;
 ctx->payload = 0;
 if (ret)
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_errors);
 /* D3: these pages left the dirty set when writeback started (the error
  * paths below re-dirty them, which re-arms dirty_folio and adds them
  * back).  Outcome split feeds the drain-rate metric. */
 if (count) {
  u64 frame_bytes = (u64)count << PAGE_SHIFT;
  struct dtfs_sb *msbi = DTFS_SB(inode->i_sb);

  /* D3: this frame's pages are no longer "in flight" once finished; the
   * subtraction pairs exactly with the addition in dtfs_wb_flush(). */
  if (msbi->budget)
   dtfs_atomic64_clamp_sub(&msbi->budget->wb_inflight_bytes, frame_bytes, false);
  if (atomic64_sub_return((s64)frame_bytes,
                          &dtfs_pool.wb_inflight_bytes) <= 0)
   atomic64_set(&dtfs_pool.wb_inflight_epoch_jiffies, 0);
  dtfs_budget_dirty_sub(msbi->budget, frame_bytes);
  if (ret)
   atomic64_add(frame_bytes,
                &DTFS_SB(inode->i_sb)->ev_wb_redirty_bytes);
  else if (!ctx->stage) {
   atomic64_add(frame_bytes,
                &DTFS_SB(inode->i_sb)->ev_wb_drained_bytes);
   atomic64_add(frame_bytes, &dtfs_pool.wb_drained_bytes);
   /* A04 window 10: a freshly acknowledged network frame proves the
    * transport works again.  Wake the staged drain out of its post-error
    * backoff so the bytes parked during a freeze start moving with the
    * first successful frame instead of the next timer tick. */
   dtfs_stage_wake(DTFS_SB(inode->i_sb));
   /* Feature 1: an acknowledged frame may be the last one; the debounced
    * digest producer re-checks settledness itself. */
   dtfs_digest_schedule(inode);
  }
  /* ctx->stage: the frame was copied into the staging area, not sent.  It
   * is charged as drained only when its staged upload is acknowledged
   * (dtfs_stage_complete), so wb_drained_bytes stays a server-ack signal
   * and cannot fake drain progress (and with it the send-stall ack clock)
   * during a frozen network. */
 }
 if (ret == -EAGAIN) {
  /* submit already redirtied the failed runs; successful runs stay clean. */
  if (ctx->sync && !ctx->error)
   ctx->error = ret;
  ctx->stop = true;
 } else if (ret && dtfs_wb_retryable(ret)) {
  if (!dtfs_inode_dying(inode)) {
   struct dtfs_inode *bdi = DTFS_I(inode);

   atomic_inc(&bdi->stage_no_cancel);
   for (i = 0; i < count; i++)
    set_page_dirty(ctx->pages[i]);
   atomic_dec(&bdi->stage_no_cancel);
  }
  /* Background writeback retries quietly; a synchronous barrier (fsync,
   * syncfs) must not report success for data that never left the client. */
  if (ctx->sync && !ctx->error)
   ctx->error = ret;
  ctx->stop = true;
 } else if (ret) {
  /* v0.3 deterministic writeback error classification:
   * - ENOSPC / EDQUOT: bounded <= DTFS_WB_CAP_RETRIES_MAX (3) retries, then
   *   terminal (release dirty budget, never pin node dirty pool forever).
   * - EACCES / EPERM / ESTALE / EROFS / ENOENT / EFBIG / EIO / EPROTO / etc.:
   *   0 retries, immediately terminal. */
  struct dtfs_inode *bdi = DTFS_I(inode);
  bool may_cap_retry = (ret == -ENOSPC || ret == -EDQUOT) &&
                       !dtfs_inode_dying(inode) &&
                       (READ_ONCE(bdi->wb_cap_retries) < DTFS_WB_CAP_RETRIES_MAX);

  if (may_cap_retry) {
   WRITE_ONCE(bdi->wb_cap_retries, READ_ONCE(bdi->wb_cap_retries) + 1U);
   atomic_inc(&bdi->stage_no_cancel);
   for (i = 0; i < count; i++)
    set_page_dirty(ctx->pages[i]);
   atomic_dec(&bdi->stage_no_cancel);
  } else {
   /* Terminal: do NOT re-dirty pages; dirty_bytes was already subtracted
    * above, so the node dirty budget is released cleanly. */
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_terminal_errors);
   WRITE_ONCE(bdi->async_err, ret);
   mapping_set_error(inode->i_mapping, ret);
  }
  if (!ctx->error)
   ctx->error = ret;
  ctx->stop = true;
 } else {
  WRITE_ONCE(DTFS_I(inode)->wb_cap_retries, 0);
 }
 {
  pgoff_t first_idx = count ? page_index(ctx->pages[0]) : 0;
  pgoff_t last_idx = count ? page_index(ctx->pages[count - 1]) : 0;

  for (i = 0; i < count; i++) {
   end_page_writeback(ctx->pages[i]);
   put_page(ctx->pages[i]);
  }
  if (count && !ret) {
   struct dtfs_sb *wsbi = DTFS_SB(inode->i_sb);
   u64 pcap = wsbi->page_cache_bytes ? wsbi->page_cache_bytes : wsbi->cache_bytes;

   if (wsbi->budget &&
       atomic64_read(&wsbi->budget->used) >
        (s64)(wsbi->pool_reserve_total + pcap - (pcap >> 2)) &&
       last_idx >= first_idx)
    invalidate_mapping_pages(inode->i_mapping, first_idx, last_idx);
   atomic64_inc(&dtfs_pool.budget_wake_seq);
   if (wq_has_sleeper(&dtfs_pool.budget_wait))
    wake_up_all(&dtfs_pool.budget_wait);
   if (!ctx->stage)
    dtfs_wb_release_idle_fh(inode);
  }
 }
}
static void dtfs_wb_frame_work(struct work_struct *work)
{
 struct dtfs_wb_job *job = container_of(work, struct dtfs_wb_job, work);
 struct dtfs_sb *sbi = job->sbi;
 unsigned int n = job->ctx.count;
 int ret;

 {
  int queued;

  atomic_dec(&sbi->wb_queued);
  queued = atomic_read(&sbi->wb_queued);
  if (queued > atomic64_read(&sbi->ev_wb_queued_max))
   atomic64_set(&sbi->ev_wb_queued_max, queued);
 }
 {
  int act = atomic_inc_return(&sbi->wb_active);

  if (act > atomic64_read(&sbi->ev_wb_active_max))
   atomic64_set(&sbi->ev_wb_active_max, act);
 }
 atomic64_inc(&sbi->ev_wb_frames);
 /* G11 W4: a queued background frame must not be handed to a lane that is
  * already black-holed -- demote it to the staging area instead (the pages
  * are under writeback and content-stable; the stage flush copies them,
  * publishes the entries and finishes the writeback).  wb_flush already
  * counted this frame as in flight, so drop that count before the flush's
  * own accounting takes over. */
 if (n && dtfs_stage_stall_demote(sbi)) {
  /* wb_flush already counted this frame as in flight; the staging flush
   * keeps that count (inflight_held) and falls back to an inline submit if
   * the staging lane cannot take it, never to another queueable job. */
  job->ctx.stage = true;
  dtfs_stage_flush(job->inode, &job->ctx, true);
  atomic_dec(&sbi->wb_active);
  atomic_dec(&sbi->wb_jobs);
  iput(job->inode);
  kvfree(job);
  return;
 }
 ret = dtfs_submit_frame(job->inode, &job->ctx);
 dtfs_wb_finish(job->inode, &job->ctx, ret);
 atomic_dec(&sbi->wb_active);
 atomic_dec(&sbi->wb_jobs);
 iput(job->inode);
 kvfree(job);
}
/* Background writeback dispatches each frame to the per-mount workqueue so a
 * single inode can have up to DTFS_WB_MAX_ACTIVE frames in flight.  Sync
 * barriers (fsync/syncfs) submit inline and wait.  Allocation failure falls
 * back to the inline path. */
static void dtfs_wb_flush(struct inode *inode, struct dtfs_wb_ctx *ctx)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_wb_job *job;
 int ret;
 if (!ctx->count)
  return;
 /* D3: count these pages as writeback in flight until dtfs_wb_finish() --
  * every exit below (async job, inline fallback, submit error) ends in
  * exactly one finish with the same count, so the subtraction always
  * pairs.  Admission subtracts this from dirty_bytes to compute Dp. */
 {
  u64 fbytes = (u64)ctx->count << PAGE_SHIFT;
  s64 before;

  if (sbi->budget)
   atomic64_add((s64)fbytes, &sbi->budget->wb_inflight_bytes);
  before = atomic64_add_return((s64)fbytes, &dtfs_pool.wb_inflight_bytes);

  /* G11 W4: remember when this continuous in-flight period started; the
   * send-stall detector needs an age that a stale ack clock cannot fake. */
  if (before - (s64)fbytes <= 0)
   atomic64_set(&dtfs_pool.wb_inflight_epoch_jiffies, (s64)jiffies);
 }
 /* Umount must own every submission: an async job queued here can outlive
  * the barrier and sit in the create-gate after the barrier did its last
  * dirty check, leaking PG_writeback into generic_shutdown_super (blocked
  * umount -> hung task -> panic).  So umounting forces the inline path. */
 if (!ctx->sync && !READ_ONCE(sbi->umounting) && sbi->wb_wq &&
     (unsigned int)atomic_read(&sbi->wb_queued) < DTFS_WB_QUEUE_MAX) {
  if (atomic_inc_return(&sbi->wb_jobs) <= (int)DTFS_WB_MAX_ACTIVE) {
   job = kvzalloc(sizeof(*job), GFP_NOFS | __GFP_NOWARN);
   if (job) {
    if (igrab(inode)) {
     int queued;
     INIT_WORK(&job->work, dtfs_wb_frame_work);
     job->inode = inode;
     job->sbi = sbi;
     memcpy(&job->ctx, ctx, sizeof(*ctx));
     ctx->count = 0;
     ctx->run_count = 0;
     ctx->payload = 0;
     atomic_inc(&sbi->wb_queued);
     queued = queue_work(sbi->wb_wq, &job->work);
     if (queued)
      return;
     /* The workqueue is draining (unmount race).  A queued false-negative
      * must not leak the job: its pages carry PG_writeback and their budget
      * references, so finish the frame inline instead. */
     atomic_dec(&sbi->wb_queued);
     atomic_dec(&sbi->wb_jobs);
     ret = dtfs_submit_frame(inode, &job->ctx);
     dtfs_wb_finish(inode, &job->ctx, ret);
     iput(inode);
     kvfree(job);
     return;
    }
    kvfree(job);
   }
  }
  atomic_dec(&sbi->wb_jobs);
 }
 ret = dtfs_submit_frame(inode, ctx);
 dtfs_wb_finish(inode, ctx, ret);
}
/* ============ G11 W2: dirty-data staging (isolated writeback) ============
 *
 * The network lane is the only route to the server; the client cache disk is
 * an extra reservoir for acknowledged-but-unsent dirty bytes.  When the
 * network writeback queue / in-flight window is saturated (the dirty worker
 * is the only caller allowed to opt in -- see dtfs_dirty_work), a dirty
 * frame is copied into <cache_disk>/dirty/<mount>/ and its pages go clean,
 * so the page cache can reclaim them; the bytes remain readable locally
 * (dtfs_stage_serve) and are uploaded in staging order once the network is
 * idle (dtfs_stage_drain_work / fsync / barrier callers).
 *
 * Invariants (prd/local-disk-cache.md A04, prd/memory-first-writes.md):
 *  - staging is volatile state, never persistence: fsync drains the staged
 *    bytes through the server barrier exactly like dirty pages, close keeps
 *    its historical writeback, and the staging namespace is discarded on
 *    epoch moves, teardown and every remount (never replayed);
 *  - a staged page never answers a read with older bytes than a write the
 *    mount already acknowledged: publish happens under the page lock the
 *    write path uses, and a newer dirty() cancels the slot;
 *  - one lane per inode: while staged bytes for an inode are pending the
 *    fresh writeback frames of that inode are deferred, so the server sees
 *    the staged (older) bytes first;
 *  - both bounds are hard: the staging directory never exceeds the mount's
 *    cache_disk_dirty_bytes capacity, and not-yet-persisted payload never
 *    exceeds cache_disk_dirty_mem_bytes; over the bound the frame simply
 *    stays on the network lane (bounded failure, never unbounded growth).
 *
 * Telemetry names are frozen with the A04 gate driver aliases:
 * staged_bytes / spill_bytes / spill_read_bytes / spill_batches /
 * spill_failures plus cache_disk_dirty_* details in /proc stats.
 */
struct dtfs_stage_hdr {
 __le32 magic;
 __le32 len;
 __le64 ino;
 __le64 mount_id;
 __le32 crc;
 __le32 reserved;
} __packed;
#define DTFS_STAGE_STOP_BUDGET (10 * HZ)
/* Node-wide registry of cache-disk bases: the first staging mount on a base
 * wipes whatever an earlier load (or a crash) left under <base>/dirty. */
struct dtfs_stage_base {
 struct list_head node;
 char *path;
 bool swept;
 unsigned int live;
};
static LIST_HEAD(dtfs_stage_bases);
static DEFINE_MUTEX(dtfs_stage_global_lock);

static void dtfs_stage_mem_put(struct dtfs_stage_mem *mem)
{
 if (mem && refcount_dec_and_test(&mem->refs))
  kvfree(mem);
}

static void dtfs_stage_ent_put(struct dtfs_stage *st,
                               struct dtfs_stage_ent *ent)
{
 if (!ent || !refcount_dec_and_test(&ent->refs))
  return;
 if (ent->mem) {
  spin_lock(&st->lock);
  if (st->mem_used >= ent->mem->len)
   st->mem_used -= ent->mem->len;
  else
   st->mem_used = 0;
  spin_unlock(&st->lock);
  dtfs_stage_mem_put(ent->mem);
 }
 bitmap_free(ent->live);
 iput(ent->inode);
 kfree(ent);
}

static bool dtfs_stage_page_live(const struct dtfs_stage_ent *ent,
                                 pgoff_t index)
{
 u64 base = ent->offset >> PAGE_SHIFT;

 if (index < base || index - base >= ent->npages)
  return false;
 return test_bit((unsigned int)(index - base), ent->live);
}

/* Payload byte offset of @index inside the staged batch ((u32)~0 = missing). */
static u32 dtfs_stage_slot(const struct dtfs_stage_ent *ent, pgoff_t index)
{
 u64 base = ent->offset >> PAGE_SHIFT;
 u32 rel, i;

 if (index < base || index - base >= ent->npages)
  return (u32)~0U;
 rel = (u32)(index - base);
 for (i = 0; i < ent->nruns; i++) {
  const struct dtfs_stage_run *run = &ent->runs[i];

  if (rel >= run->start && rel < run->start + run->npages)
   return run->file_off + (rel - run->start) * PAGE_SIZE;
 }
 return (u32)~0U;
}

/* Valid bytes of one staged page (the last page of the file may be short). */
static u32 dtfs_stage_page_bytes(const struct dtfs_stage_ent *ent,
                                 pgoff_t index)
{
 u64 base = ent->offset >> PAGE_SHIFT;
 u32 rel, i;

 if (index < base || index - base >= ent->npages)
  return 0;
 rel = (u32)(index - base);
 for (i = 0; i < ent->nruns; i++) {
  const struct dtfs_stage_run *run = &ent->runs[i];
  u64 rem;

  if (rel < run->start || rel >= run->start + run->npages)
   continue;
  rem = (u64)run->bytes - (u64)(rel - run->start) * PAGE_SIZE;
  return rem > PAGE_SIZE ? PAGE_SIZE : (u32)rem;
 }
 return 0;
}

static bool dtfs_stage_overlap(const struct dtfs_stage_ent *ent, loff_t start,
                               loff_t end)
{
 u64 first = ent->offset;
 u64 last = ent->offset + (u64)ent->npages * PAGE_SIZE;

 return first < (u64)end && last > (u64)start;
}

/* Clear every live page of @ent from the per-inode index and the counters.
 * Caller holds st->lock.  Returns the released byte count. */
static u32 dtfs_stage_release_locked(struct dtfs_stage *st,
                                     struct dtfs_stage_ent *ent)
{
 u64 base = ent->offset >> PAGE_SHIFT;
 u32 i, released = ent->live_bytes;

 for (i = 0; i < ent->npages; i++) {
  if (!test_bit(i, ent->live))
   continue;
  clear_bit(i, ent->live);
  xa_cmpxchg(&DTFS_I(ent->inode)->stage_pages, base + i, ent, NULL,
             GFP_NOWAIT);
 }
 ent->live_bytes = 0;
 ent->dead = true;
 if (st->used >= released)
  st->used -= released;
 else
  st->used = 0;
 return released;
}

/* Clear one staged page (a newer write superseded it).  Caller holds
 * st->lock. */
static void dtfs_stage_clear_page_locked(struct dtfs_stage *st,
                                         struct dtfs_stage_ent *ent,
                                         pgoff_t index)
{
 u64 base = ent->offset >> PAGE_SHIFT;
 u64 rel64 = (u64)index - base;

 /* G11 W5 (KASAN): the bitmap/payload are count-sized and indexed by the
  * page offset from the entry's base.  Only pages inside the entry may
  * touch them; an outside index (a gapped-run frame must never be
  * published) is a no-op here instead of an out-of-bounds clear_bit. */
 if (index < base || rel64 >= ent->npages)
  return;
 {
 u32 rel = (u32)rel64;

 clear_bit(rel, ent->live);
 xa_cmpxchg(&DTFS_I(ent->inode)->stage_pages, index, ent, NULL, GFP_NOWAIT);
 if (ent->live_bytes >= PAGE_SIZE)
  ent->live_bytes -= PAGE_SIZE;
 else
  ent->live_bytes = 0;
 if (st->used >= PAGE_SIZE)
  st->used -= PAGE_SIZE;
 else
  st->used = 0;
 atomic64_add(PAGE_SIZE, &st->cancelled_bytes);
 if (!ent->live_bytes)
  ent->dead = true;
 }
}

/* Move an entry off the FIFO into the zombie list; the base reference is
 * kept until dtfs_stage_reap_zombies() deletes the payload file.  Caller
 * holds st->lock. */
static void dtfs_stage_zombie_locked(struct dtfs_stage *st,
                                     struct dtfs_stage_ent *ent)
{
 if (ent->on_list) {
  list_del_init(&ent->node);
  ent->on_list = false;
  atomic_dec(&st->fifo_count);
 }
 if (!ent->zombied) {
  ent->zombied = true;
  list_add_tail(&ent->node, &st->zombies);
 }
}

static void dtfs_stage_kick(struct dtfs_sb *sbi, unsigned long delay)
{
 struct dtfs_stage *st = &sbi->stage;

 if (!READ_ONCE(st->started) || !st->drain_initialized)
  return;
 mod_delayed_work(system_unbound_wq, &st->drain_work, delay);
}

/* A04 window 10 (drain idle-after-error): a failure-driven send leaves the
 * drain in an exponential backoff (up to DTFS_STAGE_RETRY_MAX_MS) even
 * after the transport recovers, so a mount that is blocked on admission
 * can sit with hundreds of MiB staged and nothing sent until an unrelated
 * timer fires.  A live signal -- foreground admission pressure or a fresh
 * server acknowledgement -- clears the backoff and kicks the drain now.
 * The retry gate re-arms itself if the next send fails again, so this can
 * never become a hot loop. */
static void dtfs_stage_wake(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;

 if (!READ_ONCE(st->started) || READ_ONCE(sbi->stopping) ||
     READ_ONCE(sbi->umounting))
  return;
 if (!atomic_read(&st->fifo_count))
  return;
 WRITE_ONCE(st->drain_retry_at, jiffies - 1);
 WRITE_ONCE(st->drain_backoff_ms, 0);
 dtfs_stage_kick(sbi, 0);
}

/* A04 window 12 (drain-tail wake): while a staged batch of an inode is
 * draining, that inode's fresh frames are deferred behind it (the W7 send-
 * order gate) and the frames a full staging lane handed back to the network
 * lane sit dirty behind per-inode retry backoffs armed while the peer was
 * black-holed (up to 2 s).  A plain dirty kick then just re-lists them at
 * the stale deadline -- the field's last 2 x 1 MiB reached the server 1.4 s
 * after the drain row, failing the network-sent witness.  A staging-lane
 * acknowledgement (or the lane going idle) proves the transport healthy:
 * clear the stale backoffs and run every dirty worker now.  The sweep is
 * bounded by the dirty set (the tail shape is a handful of inodes) and the
 * retry gate re-arms itself if the next send fails again. */
static void dtfs_dirty_wake(struct dtfs_sb *sbi)
{
 struct dtfs_inode *di;

 if (!sbi->dirty_workers_initialized || READ_ONCE(sbi->dirty_dispatch_stop))
  return;
 spin_lock(&sbi->dirty_lock);
 list_for_each_entry(di, &sbi->dirty_inodes, dirty_node) {
  if (READ_ONCE(di->wb_defer_until))
   WRITE_ONCE(di->wb_defer_until, 0);
 }
 spin_unlock(&sbi->dirty_lock);
 dtfs_dirty_kick_all(sbi);
}

/* Delete the payload files of dead entries.  Runs outside the index lock;
 * this is also the only place an entry's base reference is dropped. */
static void dtfs_stage_reap_zombies(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent, *tmp;
 LIST_HEAD(local);

 spin_lock(&st->lock);
 list_splice_init(&st->zombies, &local);
 spin_unlock(&st->lock);
 list_for_each_entry_safe(ent, tmp, &local, node) {
  bool backed = ent->disk_backed;

  list_del_init(&ent->node);
  if (backed && ent->name[0])
   dtfs_disk_unlink_at(st->dir_path, ent->name);
  dtfs_stage_ent_put(st, ent);
 }
}

/* Transport-down errno is transient for the staging lane: the bytes stay
 * staged (and readable) until the link returns; treating it as deterministic
 * would rematerialize them as dirty pages on every connect failure. */
static bool dtfs_stage_retryable(int ret)
{
 return dtfs_wb_retryable(ret) || ret == -ENETUNREACH ||
        ret == -EHOSTUNREACH || ret == -ENETDOWN || ret == -ENOMEM;
}

static bool dtfs_stage_net_idle(struct dtfs_sb *sbi)
{
 return atomic_read(&sbi->wb_queued) == 0 &&
        atomic64_read(&dtfs_pool.wb_inflight_bytes) <= 0;
}

/* G11 W4 send-stall demotion.  A black-holed peer (SIGSTOPped proxy: TCP
 * stays connected but never answers) leaves frames in flight until their
 * RPC deadline; there is no error to react to.  Detect "in-flight bytes and
 * no acknowledgement for the stall window" and arm a demotion window during
 * which background frames are staged instead of sent.  Both clocks must be
 * older than the window: a fresh burst on an idle mount is not a stall just
 * because the last ack was long ago. */
static bool dtfs_stage_demote_armed(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;

 return READ_ONCE(st->started) && READ_ONCE(st->capacity) > 0 &&
        !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting) &&
        time_before(jiffies, READ_ONCE(st->demote_until));
}

static bool dtfs_stage_stall_demote(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 unsigned long now = jiffies, last_ack, epoch;
 unsigned int stall_ms;
 s64 inflight;
 u64 threshold;
 bool reason_admit;

 if (!READ_ONCE(st->started) || !READ_ONCE(st->capacity) ||
     READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return false;
 stall_ms = clamp_t(uint, READ_ONCE(dtfs_cache_disk_dirty_stall_ms),
                    100U, 600000U);
 last_ack = (unsigned long)atomic64_read(&dtfs_pool.drain_last_ack_jiffies);
 if (time_before(now, READ_ONCE(st->demote_until))) {
  /* The window stays armed, but its effect only exists while the lane is
   * actually silent: once an acknowledgement arrives, healthy traffic is
   * not demoted and its RPC deadlines are not capped (a slow-but-alive
   * lane must not be pushed into a timeout/redirty feedback loop). */
  return !time_before(now, last_ack + msecs_to_jiffies(stall_ms));
 }
 threshold = READ_ONCE(dtfs_cache_disk_dirty_demote_bytes);
 if (!threshold)
  threshold = READ_ONCE(dtfs_cache_disk_dirty_window_bytes);
 inflight = atomic64_read(&dtfs_pool.wb_inflight_bytes);
 if (inflight >= (s64)max_t(u64, threshold, (u64)PAGE_SIZE)) {
  epoch = (unsigned long)atomic64_read(&dtfs_pool.wb_inflight_epoch_jiffies);
  if (time_before(now, last_ack + msecs_to_jiffies(stall_ms)) ||
      time_before(now, epoch + msecs_to_jiffies(stall_ms)))
   return false;
  reason_admit = false;
 } else {
  /* A4-C2 (A04 0527 ram-pressure leg): a send that cannot even be admitted
   * -- every RPC slot pinned behind the frozen peer, dtfs_slot_get() answers
   * -EAGAIN -- never enters the in-flight state, so the shape above cannot
   * see it: in-flight stays 0, dirty pages hold the whole RAM budget and
   * write admission returns EBUSY forever.  Treat a recent admission
   * failure as the same stall, but only while the mount's RAM budget is at
   * or near its cap and nothing has been acknowledged within the stall
   * window: a merely busy-but-alive peer must not spill a healthy mount. */
  unsigned long admit_at = READ_ONCE(st->admit_stall_at);
  u64 used = (u64)atomic64_read(&sbi->budget->used);
  u64 cap = sbi->cache_bytes;

  /* A slot wait that timed out took a whole RPC deadline to produce its
   * evidence, so keep the stamp valid for one more deadline: under the
   * frozen peer the stamp and the armed window renew on the same ~30 s
   * cadence and a short (stall_ms) validity would leave gaps. */
  if (!admit_at ||
      !time_after_eq(admit_at + msecs_to_jiffies(DTFS_TIMEOUT), now))
   return false;   /* no admission failure within the last RPC deadline */
  if (!cap || used < cap - max_t(u64, cap / 10, 4ULL << 20))
   return false;
  if (time_before(now, last_ack + msecs_to_jiffies(stall_ms)))
   return false;
  reason_admit = true;
 }
 WRITE_ONCE(st->demote_until,
            now + msecs_to_jiffies(clamp_t(uint,
                 READ_ONCE(dtfs_cache_disk_dirty_demote_window_ms),
                 1000U, 600000U)));
 atomic64_inc(&st->demote_events);
 {
  unsigned int sinuse;
  unsigned long soldest;

  dtfs_slot_diag(sbi, &sinuse, &soldest, NULL);
  if (reason_admit)
   atomic64_inc(&st->demote_admit_events);
  pr_info_ratelimited("dtfs: mount_id=%llu staging demote: writeback stalled reason=%s inflight=%lld no_ack_ms=%ums budget_used=%lld budget_cap=%llu queued=%d slots=%u/%u slot_hold_ms=%lu jobs=%d staged=%llu dirty=%llu -> staging window %ums\n",
                      sbi->mount_id, reason_admit ? "admit-stall" : "inflight",
                      inflight,
                      jiffies_to_msecs(now - last_ack),
                      atomic64_read(&sbi->budget->used), sbi->cache_bytes,
                      atomic_read(&sbi->wb_queued), sinuse, sbi->slots_count,
                      soldest, atomic_read(&st->jobs),
                      READ_ONCE(st->used),
                      (unsigned long long)atomic64_read(&dtfs_pool.dirty_bytes),
                      READ_ONCE(dtfs_cache_disk_dirty_demote_window_ms));
 }
 return true;
}

/* G11 W5: the staging persist lane is "stalled" while it holds queued or
 * running persist jobs and none of them has completed for
 * cache_disk_dirty_persist_stall_ms.  A dm-suspended cache disk parks the
 * payload writes inside the worker, so this fires deterministically; a
 * merely slow disk keeps refreshing the clock on every completion. */
static bool dtfs_stage_persist_stalled_raw(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 unsigned long since, now = jiffies;
 unsigned int ms;

 if (!READ_ONCE(st->started) || atomic_read(&st->jobs) < 1)
  return false;
 ms = clamp_t(uint, READ_ONCE(dtfs_cache_disk_dirty_persist_stall_ms),
              100U, 600000U);
 since = READ_ONCE(st->persist_busy_since);
 if (!since)
  return false;
 return time_after(now, since + msecs_to_jiffies(ms));
}

static bool dtfs_stage_persist_stall(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 bool stalled = dtfs_stage_persist_stalled_raw(sbi);

 if (!stalled) {
  WRITE_ONCE(st->persist_stall_latched, false);
  return false;
 }
 if (!READ_ONCE(st->persist_stall_latched)) {
  WRITE_ONCE(st->persist_stall_latched, true);
  atomic64_inc(&st->persist_stalls);
  pr_info_ratelimited("dtfs: mount_id=%llu staging persist stalled jobs=%d -> bounded foreground failure\n",
                      sbi->mount_id, atomic_read(&st->jobs));
 }
 return true;
}

static bool dtfs_stage_enabled(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;

 return READ_ONCE(st->started) && READ_ONCE(st->capacity) > 0 &&
        !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting);
}

static bool dtfs_stage_inode_active(struct inode *inode)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

 if (!READ_ONCE(sbi->stage.started))
  return false;
 return dtfs_stage_inode_has_entries(inode);
}

/* True while the inode's staging index holds at least one real entry.
 * Reserved-but-empty xarray slots (a page that was skipped at flush time)
 * are ignored and counted: they carry no staged bytes and must never pin
 * the inode's fresh frames. */
static bool dtfs_stage_inode_has_entries(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_stage_ent *ent;
 unsigned long idx;

 if (xa_empty(&di->stage_pages))
  return false;
 xa_for_each(&di->stage_pages, idx, ent) {
  if (ent)
   return true;
 }
 atomic64_inc(&DTFS_SB(inode->i_sb)->stage.reservation_leftovers);
 return false;
}

/* True while fresh writeback frames of @inode must not overtake staged
 * (older) bytes still waiting for their upload. */
static bool dtfs_stage_order_blocked(struct inode *inode)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);

 if (!READ_ONCE(sbi->stage.started))
  return false;
 if (atomic_read(&di->stage_self))
  return false;
 if (atomic_read(&di->stage_inflight))
  return true;
 return dtfs_stage_inode_has_entries(inode);
}

/* A dirty page supersedes any staged copy of itself (a newer write exists in
 * the page cache).  Called from dtfs_dirty_folio() under the page lock. */
static void dtfs_stage_cancel_page(struct inode *inode, pgoff_t index)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent;
 bool kick = false;

 if (!READ_ONCE(st->started) || xa_empty(&DTFS_I(inode)->stage_pages))
  return;
 spin_lock(&st->lock);
 ent = xa_load(&DTFS_I(inode)->stage_pages, index);
 if (ent && dtfs_stage_page_live(ent, index)) {
  dtfs_stage_clear_page_locked(st, ent, index);
  if (!ent->inflight && !ent->live_bytes && !ent->zombied) {
   dtfs_stage_zombie_locked(st, ent);
   kick = true;
  }
 }
 spin_unlock(&st->lock);
 if (kick) {
  dtfs_stage_kick(sbi, msecs_to_jiffies(DTFS_STAGE_RETRY_MIN_MS));
  /* A04 window 12: the lane can also go idle by CANCELLATION (the app
   * rewrote pages whose staged copies were pending), not only by an
   * acknowledged upload; fire the same drain-tail wake when this cancel
   * leaves the lane idle, or the deferred tail waits out its stale
   * backoff (the review-2 fillack row caught exactly that). */
  if (!atomic_read(&st->fifo_count) && !atomic_read(&st->inflight))
   dtfs_dirty_wake(sbi);
 }
}

/* Cancel every staged page in [start, end) (truncate / hole punch). */
static void dtfs_stage_cancel_range(struct inode *inode, loff_t start,
                                    loff_t end)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_stage *st = &sbi->stage;
 struct xarray *xa = &DTFS_I(inode)->stage_pages;
 struct dtfs_stage_ent *ent;
 unsigned long idx, last;
 bool kick = false;

 if (!READ_ONCE(st->started) || end <= start || xa_empty(xa))
  return;
 idx = (unsigned long)((u64)start >> PAGE_SHIFT);
 last = end >= (loff_t)LLONG_MAX ? ULONG_MAX - 1
                                 : (unsigned long)((u64)end >> PAGE_SHIFT);
 spin_lock(&st->lock);
 while ((ent = xa_find(xa, &idx, last, XA_PRESENT))) {
  if (dtfs_stage_page_live(ent, idx)) {
   dtfs_stage_clear_page_locked(st, ent, idx);
   if (!ent->inflight && !ent->live_bytes && !ent->zombied) {
    dtfs_stage_zombie_locked(st, ent);
    kick = true;
   }
  }
  if (idx >= last)
   break;
  idx++;
 }
 spin_unlock(&st->lock);
 if (kick) {
  dtfs_stage_kick(sbi, msecs_to_jiffies(DTFS_STAGE_RETRY_MIN_MS));
  /* Same drain-tail wake as the single-page cancel (A04 window 12). */
  if (!atomic_read(&st->fifo_count) && !atomic_read(&st->inflight))
   dtfs_dirty_wake(sbi);
 }
}

/* Payload file IO (outside every staging lock). */
static int dtfs_stage_write_payload(struct dtfs_sb *sbi,
                                    struct dtfs_stage_ent *ent,
                                    const void *payload)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_hdr hdr;
 struct file *file;
 char *full;
 loff_t pos = 0;
 int ret = 0;

 full = kasprintf(GFP_NOFS, "%s/%s", st->dir_path, ent->name);
 if (!full)
  return -ENOMEM;
 file = filp_open(full, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
 if (IS_ERR(file)) {
  ret = PTR_ERR(file);
  kfree(full);
  return ret;
 }
 kfree(full);
 hdr.magic = cpu_to_le32(DTFS_STAGE_HDR_MAGIC);
 hdr.len = cpu_to_le32(ent->len);
 hdr.ino = cpu_to_le64(ent->ino);
 hdr.mount_id = cpu_to_le64(sbi->mount_id);
 hdr.crc = cpu_to_le32(crc32_le(0, payload, ent->len));
 hdr.reserved = 0;
 dtfs_host_bw_pace(&dtfs_pool.host_bw.disk_tat_ns,
                   &dtfs_pool.host_bw.disk_bytes, sizeof(hdr) + ent->len,
                   true, false, 0);
 if (kernel_write(file, &hdr, sizeof(hdr), &pos) != sizeof(hdr))
  ret = -EIO;
 else if (kernel_write(file, payload, ent->len, &pos) != ent->len)
  ret = -EIO;
 filp_close(file, NULL);
 if (ret)
  dtfs_disk_unlink_at(st->dir_path, ent->name);
 return ret;
}

static int dtfs_stage_read_header(struct file *file, struct dtfs_stage_ent *ent,
                                  struct dtfs_stage_hdr *hdr, u64 mount_id)
{
 loff_t pos = 0;

 if (i_size_read(file_inode(file)) != sizeof(*hdr) + ent->len)
  return -EILSEQ;
 if (kernel_read(file, hdr, sizeof(*hdr), &pos) != sizeof(*hdr))
  return -EILSEQ;
 if (le32_to_cpu(hdr->magic) != DTFS_STAGE_HDR_MAGIC ||
     le32_to_cpu(hdr->len) != ent->len ||
     le64_to_cpu(hdr->ino) != ent->ino ||
     le64_to_cpu(hdr->mount_id) != mount_id)
  return -EILSEQ;
 return 0;
}

static int dtfs_stage_read_payload(struct dtfs_sb *sbi,
                                   struct dtfs_stage_ent *ent, void *payload)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_hdr hdr;
 struct file *file;
 char *full;
 loff_t pos;
 int ret = 0;

 full = kasprintf(GFP_NOFS, "%s/%s", st->dir_path, ent->name);
 if (!full)
  return -ENOMEM;
 file = filp_open(full, O_RDONLY | O_NOFOLLOW, 0);
 kfree(full);
 if (IS_ERR(file))
  return PTR_ERR(file);
 ret = dtfs_stage_read_header(file, ent, &hdr, sbi->mount_id);
 pos = sizeof(hdr);
 if (!ret)
  dtfs_host_bw_pace(&dtfs_pool.host_bw.disk_tat_ns,
                    &dtfs_pool.host_bw.disk_bytes, sizeof(hdr) + ent->len,
                    true, false, 0);
 if (!ret && kernel_read(file, payload, ent->len, &pos) != ent->len)
  ret = -EILSEQ;
 if (!ret && sbi->cache_disk.verify &&
     crc32_le(0, payload, ent->len) != le32_to_cpu(hdr.crc))
  ret = -EILSEQ;
 filp_close(file, NULL);
 return ret;
}

/* Read one page slot only (the fault path must not pay a whole-batch read). */
static int dtfs_stage_read_slot(struct dtfs_sb *sbi, struct dtfs_stage_ent *ent,
                                u32 slot, void *buffer)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_hdr hdr;
 struct file *file;
 char *full;
 loff_t pos;
 int ret;

 full = kasprintf(GFP_NOFS, "%s/%s", st->dir_path, ent->name);
 if (!full)
  return -ENOMEM;
 file = filp_open(full, O_RDONLY | O_NOFOLLOW, 0);
 kfree(full);
 if (IS_ERR(file))
  return PTR_ERR(file);
 ret = dtfs_stage_read_header(file, ent, &hdr, sbi->mount_id);
 pos = sizeof(hdr) + slot;
 if (!ret && kernel_read(file, buffer, PAGE_SIZE, &pos) != PAGE_SIZE)
  ret = -EILSEQ;
 filp_close(file, NULL);
 return ret;
}

static bool dtfs_stage_space_ok(struct dtfs_sb *sbi, u64 need)
{
 struct kstatfs kst;
 struct path path;
 bool ok;

 if (kern_path(sbi->cache_disk.path, LOOKUP_DIRECTORY | LOOKUP_NO_SYMLINKS,
               &path))
  return false;
 if (vfs_statfs(&path, &kst)) {
  path_put(&path);
  return false;
 }
 ok = dtfs_cdisk_min_free_ok(dtfs_disk_fs_free(&kst),
                             sbi->cache_disk.min_free_bytes, need);
 path_put(&path);
 return ok;
}

/* Serve one read request from the staging area.  Returns 1 when served
 * (req->length set), 0 when no staged page covers it, and a negative errno
 * when the page is staged but the payload cannot be read: the caller must
 * fail the read rather than answer with server bytes that may be older. */
static int dtfs_stage_serve(struct dtfs_sb *sbi, struct dtfs_read_req *req)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent;
 struct dtfs_stage_mem *mem = NULL;
 struct inode *inode;
 pgoff_t index = req->offset >> PAGE_SHIFT;
 u32 slot;
 loff_t size;
 u32 length;
 int ret = 0;

 if (!READ_ONCE(st->started) || req->size != PAGE_SIZE ||
     READ_ONCE(req->abandoned))
  return 0;
 inode = ilookup(sbi->sb, req->ino);
 if (!inode)
  return 0;
 spin_lock(&st->lock);
 ent = xa_load(&DTFS_I(inode)->stage_pages, index);
 if (ent && !ent->dead && ent->epoch == READ_ONCE(sbi->claim_epoch) &&
     dtfs_stage_page_live(ent, index)) {
  slot = dtfs_stage_slot(ent, index);
  if (slot != (u32)~0U) {
   refcount_inc(&ent->refs);
   if (ent->mem) {
    refcount_inc(&ent->mem->refs);
    mem = ent->mem;
   }
  } else {
   ent = NULL;
  }
 } else {
  ent = NULL;
 }
 spin_unlock(&st->lock);
 if (!ent) {
  iput(inode);
  return 0;
 }
 size = i_size_read(inode);
 length = size > req->offset ? (u32)min_t(loff_t, PAGE_SIZE,
                                          size - req->offset) : 0;
 if (!length) {
  /* The staged page now sits beyond a shortened EOF; the normal path
   * decides (the truncate already invalidated these pages). */
  ret = 0;
  goto out;
 }
 if (mem) {
  dtfs_read_store(req, mem->data + slot, min_t(u32, length, PAGE_SIZE));
  ret = 1;
 } else if (!ent->disk_backed) {
  /* Persistence is pending and the memory copy was just released: treat as
   * a miss; the page itself is usually still cached. */
  ret = 0;
 } else {
  void *buffer = kmalloc(PAGE_SIZE, GFP_NOFS | __GFP_NOWARN);

  if (!buffer) {
   ret = -ENOMEM;
  } else {
   ret = dtfs_stage_read_slot(sbi, ent, slot, buffer);
   if (!ret) {
    dtfs_read_store(req, buffer, length);
    ret = 1;
   } else if (ret == -ENOENT) {
    ret = 0;   /* cancelled and reaped: fall back to the server */
   } else {
    atomic64_inc(&st->failures);
    ret = -EIO;
   }
   kfree(buffer);
  }
 }
 if (ret > 0) {
  atomic64_inc(&st->reads);
  atomic64_add(length, &st->read_bytes);
 }
out:
 if (mem)
  dtfs_stage_mem_put(mem);
 dtfs_stage_ent_put(st, ent);
 iput(inode);
 return ret;
}

/* ---- staging admission (dirty worker path only) ---- */
static bool dtfs_stage_absorb(struct dtfs_sb *sbi, struct inode *inode,
                               bool allow_stage)
{
 struct dtfs_stage *st = &sbi->stage;
 bool demote;
 u64 window;

 if (!dtfs_stage_enabled(sbi) || !S_ISREG(inode->i_mode))
  return false;
 if (READ_ONCE(sbi->flush_on_sync) || atomic_read(&st->barrier))
  return false;
 if (!allow_stage)
  return false;
 /* A04 window 10: evaluate the demotion state BEFORE the first use below.
  * The old ordering read this stack slot uninitialized, so whether a
  * claimed batch blocked staging was effectively random; the demotion
  * contract needs it deterministic. */
 demote = dtfs_stage_stall_demote(sbi);
 /* A claimed batch blocks NEW staging of the same inode only while the
  * drain is making progress; during a demotion window the claim is exactly
  * the jammed upload (a frozen send holds it for up to a full RPC
  * deadline), and refusing to stage the inode's dirty tail then wedges the
  * whole mount: the tail can neither be sent nor staged while the budget
  * stays full (A04 window 9, staged/dirty/budget constant across waves).
  * Staging a newer batch does not break the send-order contract: the
  * proven order is the FIFO, and the claimed older entry is uploaded
  * before anything appended behind it. */
 if (!demote && atomic_read(&DTFS_I(inode)->stage_inflight))
  return false;
 /* G11 W4: during a send-stall demotion window an inode with frames stuck
  * on the dead lane is exactly the inode whose *dirty tail* must move to
  * staging; the pages under writeback are disjoint from the dirty pages the
  * stage flush publishes, and the order gate still serialises the inode's
  * fresh frames behind the staged batch. */
 if (!demote && mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
  return false;
 if (READ_ONCE(DTFS_I(inode)->epoch) != READ_ONCE(sbi->claim_epoch))
  return false;
 if (dtfs_inode_unreachable(inode))
  return false;
 if (time_before(jiffies, READ_ONCE(st->gate_until)))
  return false;
 if (atomic_read(&st->jobs) >= DTFS_STAGE_MAX_JOBS)
  return false;
 if (READ_ONCE(dtfs_param_stage_force) || demote)
  return true;
 window = READ_ONCE(dtfs_cache_disk_dirty_window_bytes);
 return atomic_read(&sbi->wb_queued) >= max_t(int, 2, DTFS_WB_QUEUE_MAX / 2) ||
        atomic_read(&sbi->wb_jobs) >= (int)DTFS_WB_MAX_ACTIVE ||
        atomic64_read(&dtfs_pool.wb_inflight_bytes) >= (s64)window;
}

static void dtfs_stage_persist_work(struct work_struct *work)
{
 struct dtfs_stage_job *job = container_of(work, struct dtfs_stage_job,
                                           work);
 struct dtfs_sb *sbi = job->sbi;
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent = job->ent;
 struct dtfs_stage_mem *mem;
 int ret;

 spin_lock(&st->lock);
 mem = ent->mem;
 if (mem)
  refcount_inc(&mem->refs);
 spin_unlock(&st->lock);
 /* G11 W5 test injection: emulate a suspended cache disk by parking the
  * payload write.  Teardown always breaks the park. */
 if (READ_ONCE(dtfs_param_stage_persist_stall)) {
  unsigned long until = jiffies + msecs_to_jiffies(600000);

  while (READ_ONCE(dtfs_param_stage_persist_stall) &&
         time_before(jiffies, until) &&
         !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting))
   schedule_timeout_interruptible(msecs_to_jiffies(50));
 }
 if (mem) {
  bool dropped_entry_ref = false;

  if (!dtfs_stage_space_ok(sbi, mem->len))
   ret = -ENOSPC;
  else
   ret = dtfs_stage_write_payload(sbi, ent, mem->data);
  if (!ret) {
   spin_lock(&st->lock);
   if (ent->mem == mem) {
    if (st->mem_used >= mem->len)
     st->mem_used -= mem->len;
    else
     st->mem_used = 0;
    ent->mem = NULL;
    dropped_entry_ref = true;
   }
   ent->disk_backed = true;
   spin_unlock(&st->lock);
   if (dropped_entry_ref)
    dtfs_stage_mem_put(mem);   /* the entry's reference */
  } else {
   /* The payload stays memory-backed (still readable and drainable);
    * the lane pauses so a bad/slow disk does not become the bottleneck. */
   WRITE_ONCE(st->gate_until,
              jiffies + msecs_to_jiffies(clamp_t(uint,
                    READ_ONCE(dtfs_cache_disk_dirty_gate_ms), 100U, 600000U)));
   atomic64_inc(&st->persist_errors);
   atomic64_inc(&st->failures);
   pr_warn_ratelimited("dtfs: dirty staging payload write failed (%d); staging paused briefly\n",
                       ret);
  }
  dtfs_stage_mem_put(mem);      /* the job's reference */
 }
 /* Persist-lane progress clock: a completion while other jobs remain keeps
  * the lane alive; an empty queue clears the clock. */
 if (atomic_dec_and_test(&st->jobs))
  WRITE_ONCE(st->persist_busy_since, 0);
 else
  WRITE_ONCE(st->persist_busy_since, jiffies);
 dtfs_stage_ent_put(st, ent);   /* the job's reference */
 kfree(job);
}

/* Copy one collected background frame into the staging area.  Publishes the
 * per-page slots under the page lock (so a concurrent dirty() either runs
 * before the copy -- our copy then carries the new content -- or after it
 * and cancels the slot), then the pages go clean. */
/* Fallback for a frame the staging lane cannot take: with the frame's
 * in-flight count already held by the caller, submit it inline (bounded by
 * the demote deadline cap when armed); otherwise hand it to the ordinary
 * flush path (which queues or submits and owns the accounting). */
static void dtfs_stage_flush_fallback(struct inode *inode,
                                      struct dtfs_wb_ctx *ctx,
                                      bool inflight_held)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

 /* The frame is leaving the staging lane for the network lane: clear the
  * marker so its completion counts as a real server acknowledgement. */
 ctx->stage = false;
 /* A04 window 9: while the demotion window is armed the network lane is
  * black-holed; parking the frame in a 30 s failing send tags its pages
  * writeback -- unstaged and unreclaimable -- which is exactly how the
  * dirty tail resisted demotion (staged/dirty/budget constant across
  * waves).  Keep such frames dirty instead: a bounded failure the dirty
  * worker or the kernel flusher retries, and a later demotion attempt can
  * stage them. */
 if (!ctx->sync && dtfs_stage_stall_demote(sbi)) {
  unsigned int i;

  if (inflight_held) {
   dtfs_wb_finish(inode, ctx, -EBUSY);   /* redirties and pairs the count */
   return;
  }
  /* A04 window 11: this branch finishes the frame BY HAND (no
   * dtfs_wb_finish), so the writeback-start charges stay standing -- the
   * pages are dirty again and keep exactly those charges.  A plain
   * set_page_dirty() here would add a SECOND charge per page (the pages
   * were clean when write_cache_pages() collected them); when the pages
   * later flush clean the pair never rebalances and a phantom
   * frame-sized residue pins the idle quiesce gate (field shape: exactly
   * 1 MiB dirty with dirty_inodes=0 after one staging-capacity bypass).
   * dtfs_redirty_page() is the bookkeeping re-dirty that compensates its
   * own charge, and it also suppresses the staged-slot cancel for a
   * content-unchanged re-mark. */
  for (i = 0; i < ctx->count; i++)
   dtfs_redirty_page(ctx->pages[i]);
  for (i = 0; i < ctx->count; i++) {
   end_page_writeback(ctx->pages[i]);
   put_page(ctx->pages[i]);
  }
  ctx->count = 0;
  ctx->run_count = 0;
  ctx->payload = 0;
  ctx->stop = false;
  return;
 }
 if (inflight_held) {
  int ret = dtfs_submit_frame(inode, ctx);

  dtfs_wb_finish(inode, ctx, ret);
  return;
 }
 dtfs_wb_flush(inode, ctx);
}

static void dtfs_stage_flush(struct inode *inode, struct dtfs_wb_ctx *ctx,
                             bool inflight_held)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent = NULL;
 struct dtfs_stage_mem *mem = NULL;
 struct dtfs_stage_job *job = NULL;
 struct dtfs_inode *di = DTFS_I(inode);
 unsigned long *live = NULL;
 pgoff_t base;
 u32 npages = ctx->count, len, i, r, file_off = 0;

 if (!ctx->count)
  return;
 if (!ctx->stage || !dtfs_stage_enabled(sbi)) {
  dtfs_stage_flush_fallback(inode, ctx, inflight_held);
  return;
 }
 len = npages << PAGE_SHIFT;
 if (len > DTFS_MAX_PAYLOAD) {
  dtfs_stage_flush_fallback(inode, ctx, inflight_held);
  return;
 }
 /* G11 W5 (KASAN 2026-11-19): the entry's per-page state is indexed by the
  * page offset from ctx->pages[0]; only runs that tile that space back to
  * back can be published.  A frame with gaps (the actor collected pages
  * around holes that another flush owns) would index past the bitmap. */
 for (r = 1; r < ctx->run_count; r++) {
  if (ctx->runs[r].start !=
      ctx->runs[r - 1].start + ctx->runs[r - 1].pages)
   break;
 }
 if (r != ctx->run_count) {
  atomic64_inc(&st->gapped_frames);
  dtfs_stage_flush_fallback(inode, ctx, inflight_held);
  return;
 }
 spin_lock(&st->lock);
 if (st->used + len > st->capacity ||
     st->mem_used + len > READ_ONCE(dtfs_cache_disk_dirty_mem_bytes)) {
  spin_unlock(&st->lock);
  atomic64_inc(&st->full_bypass);
  dtfs_stage_flush_fallback(inode, ctx, inflight_held);
  return;
 }
 /* Reserve now: the capacity bound is a hard bound even with several
  * staging workers running concurrently. */
 st->used += len;
 st->mem_used += len;
 spin_unlock(&st->lock);
 if (time_before(jiffies, READ_ONCE(st->demote_until))) {
  atomic64_add(len, &st->demote_bytes);   /* G11 W4 send-stall demotion */
  /* A04 window 9: staged pages are clean, so their page charges are only
   * returned by reclaim; during a demotion the foreground admission may
   * sit in the dirty-byte throttle instead of the page-budget wait, so
   * nothing would trigger that reclaim and the budget would stay pinned
   * while staged bytes pile up.  Reclaim here so every demotion batch
   * actually hands its budget back. */
  if ((u64)atomic64_read(&sbi->budget->used) >
      sbi->cache_bytes - sbi->cache_bytes / 8)
   dtfs_reclaim_clean(sbi->sb, false);
 }

 u32 cleared_pages = 0;

 ent = kzalloc(struct_size(ent, runs, ctx->run_count), GFP_NOFS | __GFP_NOWARN);
 live = bitmap_zalloc(npages, GFP_NOFS | __GFP_NOWARN);
 mem = kvmalloc(struct_size(mem, data, len), GFP_NOFS | __GFP_NOWARN);
 if (!ent || !live || !mem || !igrab(inode))
  goto fallback;
 refcount_set(&ent->refs, 1);
 ent->inode = inode;
 ent->ino = inode->i_ino;
 ent->epoch = READ_ONCE(sbi->claim_epoch);
 ent->npages = npages;
 ent->len = len;
 ent->live_bytes = len;
 ent->nruns = ctx->run_count;
 refcount_set(&mem->refs, 1);
 mem->len = len;
 ent->mem = mem;
 ent->live = live;
 bitmap_fill(live, npages);
 base = ctx->pages[0]->index;
 ent->offset = (u64)base << PAGE_SHIFT;
 for (r = 0; r < ctx->run_count; r++) {
  ent->runs[r].start = (u32)(ctx->runs[r].start - base);
  ent->runs[r].npages = ctx->runs[r].pages;
  ent->runs[r].file_off = file_off;
  ent->runs[r].bytes = (u32)ctx->runs[r].bytes;
  file_off += ctx->runs[r].pages << PAGE_SHIFT;
 }
 {
  /* The drain iterates the run table; a frame whose run table does not
   * tile the payload exactly is a hard geometry bug (it would index the
   * per-page state out of bounds).  Detect it at publish time too. */
  u64 pages_sum = 0;
  bool geometry_bad = false;

  for (r = 0; r < ctx->run_count; r++) {
   pages_sum += ctx->runs[r].pages;
   if (!ent->runs[r].npages ||
       (u64)ent->runs[r].start + ent->runs[r].npages > npages)
    geometry_bad = true;
  }
  if (pages_sum != npages || geometry_bad)
   pr_err_ratelimited("dtfs: staging publish geometry npages=%u runs=%u pages_sum=%llu bad=%d ino=%llu off=%llu\n",
                      npages, ctx->run_count, pages_sum,
                      geometry_bad ? 1 : 0,
                      (unsigned long long)ent->ino,
                      (unsigned long long)ent->offset);
 }
 if (atomic_read(&st->barrier) || READ_ONCE(sbi->flush_on_sync) ||
     READ_ONCE(sbi->umounting))
  goto fallback;
 scnprintf(ent->name, sizeof(ent->name), "s-%llx-%llx",
           sbi->mount_id, (unsigned long long)st->seq++);
 /* Preallocate the xarray nodes so the store below never allocates under
  * the page lock. */
 for (i = 0; i < npages; i++) {
  pgoff_t index = ctx->pages[i]->index;
  int rret;

  spin_lock(&st->lock);
  xa_erase(&di->stage_pages, index);
  spin_unlock(&st->lock);
  rret = xa_reserve(&di->stage_pages, index, GFP_NOFS);
  if (rret)
   goto fallback;
 }
 for (i = 0; i < npages; i++) {
  struct page *page = ctx->pages[i];
  u64 off = (u64)page->index << PAGE_SHIFT;
  u32 slot = dtfs_stage_slot(ent, page->index);
  void *addr;
  loff_t size;
  u32 bytes;

  if (slot == (u32)~0U) {
   /* Not part of any run: drop the reservation so it can never pin the
    * inode's order gate. */
   spin_lock(&st->lock);
   dtfs_stage_clear_page_locked(st, ent, page->index);
   xa_erase(&di->stage_pages, page->index);
   spin_unlock(&st->lock);
   cleared_pages++;
   if (!ent->live_bytes)
    goto fallback;
   continue;
  }
  lock_page(page);
  size = i_size_read(inode);
  bytes = size > (loff_t)off ? (u32)min_t(loff_t, PAGE_SIZE,
                                          size - (loff_t)off) : 0;
  if (!bytes) {
   /* A truncate raced the frame: the page no longer carries data. */
   spin_lock(&st->lock);
   dtfs_stage_clear_page_locked(st, ent, page->index);
   xa_erase(&di->stage_pages, page->index);
   spin_unlock(&st->lock);
   cleared_pages++;
   unlock_page(page);
   if (!ent->live_bytes)
    goto fallback;
   continue;
  }
  addr = kmap_local_page(page);
  memcpy(mem->data + slot, addr, bytes);
  if (bytes < PAGE_SIZE)
   memset(mem->data + slot + bytes, 0, PAGE_SIZE - bytes);
  kunmap_local(addr);
  spin_lock(&st->lock);
  {
   /* The slot was reserved before the page lock, so this cannot allocate;
    * a failure would leave a page whose only copy is the staging payload
    * unreachable from the index -- undo it instead. */
   void *old = xa_store(&di->stage_pages, page->index, ent, GFP_NOWAIT);

   if (IS_ERR(old)) {
    dtfs_stage_clear_page_locked(st, ent, page->index);
    spin_unlock(&st->lock);
    cleared_pages++;
    unlock_page(page);
    if (!ent->live_bytes)
     goto fallback;
    continue;
   }
  }
  spin_unlock(&st->lock);
  unlock_page(page);
 }
 spin_lock(&st->lock);
 list_add_tail(&ent->node, &st->fifo);
 ent->on_list = true;
 atomic_inc(&st->fifo_count);
 spin_unlock(&st->lock);
 atomic64_inc(&st->batches);
 atomic64_add(len, &st->spill_bytes);
 /* Pair with dtfs_wb_finish()'s inflight subtraction (an already-held
  * count from the job demotion path is not added twice). */
 if (!inflight_held) {
  if (sbi->budget)
   atomic64_add(len, &sbi->budget->wb_inflight_bytes);
  atomic64_add(len, &dtfs_pool.wb_inflight_bytes);
 }
 dtfs_wb_finish(inode, ctx, 0);
 job = kzalloc(sizeof(*job), GFP_NOFS | __GFP_NOWARN);
 if (job && st->wq) {
  refcount_inc(&ent->refs);
  job->sbi = sbi;
  job->ent = ent;
  INIT_WORK(&job->work, dtfs_stage_persist_work);
  if (atomic_inc_return(&st->jobs) == 1)
   WRITE_ONCE(st->persist_busy_since, jiffies);
  if (!queue_work(st->wq, &job->work)) {
   atomic_dec(&st->jobs);
   dtfs_stage_ent_put(st, ent);
   kfree(job);
  }
 } else {
  kfree(job);
 }
 dtfs_stage_kick(sbi, msecs_to_jiffies(DTFS_STAGE_RETRY_MIN_MS));
 return;

fallback:
 /* The entry was never published on the FIFO, so only the local
  * reservations/stores can reference it: erase both kinds of slot. */
 if (ent) {
  for (i = 0; i < npages; i++) {
   spin_lock(&st->lock);
   xa_erase(&di->stage_pages, ctx->pages[i]->index);
   spin_unlock(&st->lock);
  }
 }
 if (ent) {
  /* Drop the memory copy and the inode reference (never through the base
   * reference: the entry was never published). */
  if (ent->mem) {
   dtfs_stage_mem_put(ent->mem);
   ent->mem = NULL;
  } else if (mem) {
   /* The local copy still owns its reference when the entry never got
    * it attached (allocation failed after the entry was allocated). */
   dtfs_stage_mem_put(mem);
  }
  if (!ent->live && live)
   bitmap_free(live);
  if (ent->inode)
   iput(ent->inode);
  bitmap_free(ent->live);
  kfree(ent);
 } else {
  bitmap_free(live);
  if (mem)
   dtfs_stage_mem_put(mem);
 }
 spin_lock(&st->lock);
 {
  /* K6: per-page clears already retired PAGE_SIZE each from st->used;
  * retire only the still-live remainder here (over-retiring drifted the
  * capacity gauge below the configured bound). */
  u64 live = len - (u64)cleared_pages * PAGE_SIZE;

  if (live > len)
   live = len;
  if (st->used >= live)
   st->used -= live;
  else
   st->used = 0;
 }
 /* Review (pre-existing, ada3935dfc): the capacity reservation charged
  * mem_used unconditionally, but the old per-entry retirement only ran
  * inside `if (ent->mem)` -- NULL whenever kvmalloc/bitmap/igrab failed
  * before the fields were attached -- so allocation failures permanently
  * pinned the staging memory accounting and silently disabled the lane.
  * Retire it unconditionally here. */
 if (st->mem_used >= len)
  st->mem_used -= len;
 else
  st->mem_used = 0;
 spin_unlock(&st->lock);
 dtfs_stage_flush_fallback(inode, ctx, inflight_held);
}

static void dtfs_wb_flush_ctx(struct inode *inode, struct dtfs_wb_ctx *ctx)
{
 if (ctx->stage)
  dtfs_stage_flush(inode, ctx, false);
 else
  dtfs_wb_flush(inode, ctx);
}

static struct dtfs_stage_ent *dtfs_stage_claim(struct dtfs_sb *sbi,
                                               struct inode *only,
                                               loff_t start, loff_t end,
                                               bool *busy)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent;

 *busy = false;
 spin_lock(&st->lock);
 list_for_each_entry(ent, &st->fifo, node) {
  if (!ent->live_bytes)
   continue;
  if (only && ent->inode != only)
   continue;
  if (only && !dtfs_stage_overlap(ent, start, end))
   continue;
  if (ent->inflight) {
   *busy = true;
   continue;
  }
  ent->inflight = true;
  refcount_inc(&ent->refs);
  atomic_inc(&DTFS_I(ent->inode)->stage_inflight);
  atomic_inc(&st->inflight);
  spin_unlock(&st->lock);
  return ent;
 }
 spin_unlock(&st->lock);
 return NULL;
}

static void dtfs_stage_unclaim(struct dtfs_sb *sbi, struct dtfs_stage_ent *ent)
{
 struct dtfs_stage *st = &sbi->stage;

 spin_lock(&st->lock);
 ent->inflight = false;
 atomic_dec(&DTFS_I(ent->inode)->stage_inflight);
 atomic_dec(&st->inflight);
 spin_unlock(&st->lock);
 dtfs_stage_ent_put(st, ent);
}

/* Build one upload frame from live staged pages; frees its temp pages. */
static int dtfs_stage_send_ctx(struct inode *inode, struct dtfs_wb_ctx *ctx)
{
 int ret;
 unsigned int i;

 if (!ctx->count)
  return 0;
 atomic_inc(&DTFS_I(inode)->stage_self);
 ret = dtfs_submit_frame(inode, ctx);
 atomic_dec(&DTFS_I(inode)->stage_self);
 for (i = 0; i < ctx->count; i++)
  __free_page(ctx->pages[i]);
 ctx->count = 0;
 ctx->run_count = 0;
 ctx->payload = 0;
 ctx->stop = false;
 return ret;
}

static int dtfs_stage_ctx_add(struct inode *inode, struct dtfs_wb_ctx *ctx,
                              struct page *page, u32 bytes)
{
 struct dtfs_wb_run *run;
 bool extend = false;
 int ret;

 if (ctx->count == ARRAY_SIZE(ctx->pages)) {
  ret = dtfs_stage_send_ctx(inode, ctx);
  if (ret)
   return ret;
 }
 if (ctx->run_count) {
  run = &ctx->runs[ctx->run_count - 1];
  extend = page->index == run->start + run->pages &&
           ctx->payload + bytes + dtfs_run_overhead(ctx->run_count) <=
            DTFS_MAX_PAYLOAD;
 }
 if (!extend) {
  if (ctx->run_count &&
      (ctx->run_count >= DTFS_BATCH_MAX_ITEMS ||
       ctx->payload + bytes + dtfs_run_overhead(ctx->run_count + 1) >
        DTFS_MAX_PAYLOAD)) {
   ret = dtfs_stage_send_ctx(inode, ctx);
   if (ret)
    return ret;
  }
  if (ctx->run_count >= DTFS_BATCH_MAX_ITEMS ||
      ctx->count >= ARRAY_SIZE(ctx->pages))
   return -E2BIG;
  run = &ctx->runs[ctx->run_count++];
  run->start = page->index;
  run->pages = 0;
  run->first = ctx->count;
  run->bytes = 0;
 }
 ctx->pages[ctx->count++] = page;
 run->pages++;
 run->bytes += bytes;
 ctx->payload += bytes;
 return 0;
}

/* Upload one claimed staged batch.  Returns 0 on success; the caller owns
 * the entry either way (complete / unclaim / drop). */
static int dtfs_stage_send(struct dtfs_sb *sbi, struct dtfs_stage_ent *ent)
{
 struct dtfs_stage *st = &sbi->stage;
 struct inode *inode = ent->inode;
 struct dtfs_stage_mem *mem = NULL;
 struct dtfs_wb_ctx *ctx = NULL;
 unsigned long *live = NULL;
 void *buffer = NULL;
 const void *payload = NULL;
 u32 i, r, j;
 int ret = 0;

 if (READ_ONCE(DTFS_I(inode)->epoch) != READ_ONCE(sbi->claim_epoch))
  return -ESTALE;
 if (dtfs_inode_unreachable(inode))
  return -ENOENT;
 spin_lock(&st->lock);
 if (ent->mem) {
  refcount_inc(&ent->mem->refs);
  mem = ent->mem;
 }
 spin_unlock(&st->lock);
 if (!mem) {
  if (!ent->disk_backed)
   return -EAGAIN;
  buffer = kvmalloc(ent->len, GFP_NOFS | __GFP_NOWARN);
  if (!buffer)
   return -ENOMEM;
  ret = dtfs_stage_read_payload(sbi, ent, buffer);
  if (ret)
   goto out;
  atomic64_add(ent->len, &st->drain_read_bytes);
  payload = buffer;
 } else {
  payload = mem->data;
 }
 live = bitmap_zalloc(ent->npages, GFP_NOFS | __GFP_NOWARN);
 ctx = kvzalloc(sizeof(*ctx), GFP_NOFS | __GFP_NOWARN);
 if (!live || !ctx) {
  ret = -ENOMEM;
  goto out;
 }
 spin_lock(&st->lock);
 for (i = 0; i < ent->npages; i++)
  if (test_bit(i, ent->live))
   __set_bit(i, live);
 spin_unlock(&st->lock);
 for (r = 0; r < ent->nruns && !ret; r++) {
  const struct dtfs_stage_run *run = &ent->runs[r];

  if (run->start >= ent->npages ||
      run->npages > ent->npages ||
      run->start + run->npages > ent->npages) {
   pr_err_ratelimited("dtfs: staging run geometry npages=%u nruns=%u r=%u start=%u rnpages=%u bytes=%u file_off=%u offset=%llu ino=%llu\n",
                      ent->npages, ent->nruns, r, run->start,
                      run->npages, run->bytes, run->file_off,
                      (unsigned long long)ent->offset,
                      (unsigned long long)ent->ino);
  }
  for (j = 0; j < run->npages && !ret; j++) {
   u32 rel = run->start + j;
   u32 slot;
   u64 rem;
   u32 bytes;
   struct page *page;
   void *addr;

   /* A malformed run must never index the live bitmap out of bounds. */
   if ((u64)rel >= ent->npages)
    continue;
   slot = run->file_off + j * PAGE_SIZE;
   rem = (u64)run->bytes - (u64)j * PAGE_SIZE;
   bytes = rem > PAGE_SIZE ? PAGE_SIZE : (u32)rem;
   if (!rem || !test_bit(rel, live))
    continue;
   page = alloc_page(GFP_NOFS | __GFP_NOWARN);
   if (!page) {
    ret = -ENOMEM;
    break;
   }
   page->index = (ent->offset >> PAGE_SHIFT) + rel;
   addr = kmap_local_page(page);
   memcpy(addr, payload + slot, bytes);
   if (bytes < PAGE_SIZE)
    memset((char *)addr + bytes, 0, PAGE_SIZE - bytes);
   kunmap_local(addr);
   ret = dtfs_stage_ctx_add(inode, ctx, page, bytes);
   if (ret) {
    __free_page(page);
    break;
   }
  }
 }
 if (!ret)
  ret = dtfs_stage_send_ctx(inode, ctx);
out:
 if (ctx) {
  /* Any frame not submitted (error exit or trailing fragment) is dropped:
   * a retry re-reads the payload and resends whole live pages. */
  for (i = 0; i < ctx->count; i++)
   __free_page(ctx->pages[i]);
  kvfree(ctx);
 }
 if (buffer)
  kvfree(buffer);
 if (live)
  bitmap_free(live);
 if (mem)
  dtfs_stage_mem_put(mem);
 return ret;
}

/* Successful upload: drop the entry from the FIFO, release its slots and
 * let the drain worker delete the payload file. */
static void dtfs_stage_complete(struct dtfs_sb *sbi, struct dtfs_stage_ent *ent)
{
 struct dtfs_stage *st = &sbi->stage;
 u32 released;

 spin_lock(&st->lock);
 released = dtfs_stage_release_locked(st, ent);
 dtfs_stage_zombie_locked(st, ent);
 ent->inflight = false;
 atomic_dec(&DTFS_I(ent->inode)->stage_inflight);
 atomic_dec(&st->inflight);
 spin_unlock(&st->lock);
 atomic64_add(released, &st->drain_bytes);
 /* Server acknowledgement for bytes that were published into staging (the
  * publish path does not charge wb_drained): count them exactly once, here,
  * where the peer confirms them. */
 atomic64_add(released, &sbi->ev_wb_drained_bytes);
 atomic64_add(released, &dtfs_pool.wb_drained_bytes);
 /* A completed staged upload is a server acknowledgement: the drain lane
  * is alive.  Keep the send-stall clock honest (it otherwise only advances
  * on fresh writeback completions, so a healthy staged drain would look
  * like silence and could arm a false demotion window). */
 atomic64_set(&dtfs_pool.drain_last_ack_jiffies, (s64)jiffies);
 /* Feature 1: a staged upload ack may settle the inode. */
 dtfs_digest_schedule(ent->inode);
 dtfs_wb_release_idle_fh(ent->inode);
 dtfs_stage_ent_put(st, ent);   /* the drain owner's reference */
 dtfs_stage_kick(sbi, msecs_to_jiffies(DTFS_STAGE_RETRY_MIN_MS));
 /* Fresh frames of this inode were deferred behind the staged batch; give
  * the dirty worker a nudge so they are retried promptly.  When this
  * completion leaves the lane idle, that nudge must be the drain-tail
  * wake: the deferred tail's per-inode backoff is stale once the transport
  * has acknowledged staged bytes, and only the swept wake gets it out
  * inside the drain bound (A04 window 12). */
 if (!atomic_read(&st->fifo_count) && !atomic_read(&st->inflight))
  dtfs_dirty_wake(sbi);
 else
  dtfs_dirty_kick(sbi, 0);
}

/* Deterministic upload failure: put the bytes back into the page cache so
 * the normal writeback path owns them (and surfaces the error), then drop
 * the staged entry.  Never silently loses acknowledged bytes. */
static void dtfs_stage_fail(struct dtfs_sb *sbi, struct dtfs_stage_ent *ent,
                            int err)
{
 struct dtfs_stage *st = &sbi->stage;
 struct inode *inode = ent->inode;
 struct dtfs_stage_mem *mem = NULL;
 unsigned long *live = NULL;
 void *buffer = NULL;
 const void *payload = NULL;
 u64 base = ent->offset >> PAGE_SHIFT;
 u32 i;

 atomic64_inc(&st->failures);
 spin_lock(&st->lock);
 if (ent->mem) {
  refcount_inc(&ent->mem->refs);
  mem = ent->mem;
 }
 spin_unlock(&st->lock);
 if (mem) {
  payload = mem->data;
 } else if (ent->disk_backed) {
  buffer = kvmalloc(ent->len, GFP_NOFS | __GFP_NOWARN);
  if (!buffer || dtfs_stage_read_payload(sbi, ent, buffer)) {
   kvfree(buffer);
   buffer = NULL;
  } else {
   payload = buffer;
  }
 }
 live = bitmap_zalloc(ent->npages, GFP_NOFS | __GFP_NOWARN);
 if (live) {
  spin_lock(&st->lock);
  for (i = 0; i < ent->npages; i++)
   if (test_bit(i, ent->live))
    __set_bit(i, live);
  spin_unlock(&st->lock);
 }
 if (payload && live) {
  for (i = 0; i < ent->npages; i++) {
   struct page *page;
   u32 slot, bytes;
   void *addr;

   if (!test_bit(i, live))
    continue;
   slot = dtfs_stage_slot(ent, base + i);
   bytes = dtfs_stage_page_bytes(ent, base + i);
   if (slot == (u32)~0U || !bytes)
    continue;
   page = pagecache_get_page(inode->i_mapping, base + i,
                             FGP_LOCK | FGP_CREAT, GFP_NOFS);
   if (!page)
    continue;
   if (!PagePrivate(page))
    (void)dtfs_page_try_reserve(page);
   if (!PageUptodate(page)) {
    addr = kmap_local_page(page);
    memcpy(addr, payload + slot, bytes);
    if (bytes < PAGE_SIZE)
     memset((char *)addr + bytes, 0, PAGE_SIZE - bytes);
    kunmap_local(addr);
    SetPageUptodate(page);
   }
   set_page_dirty(page);
   unlock_page(page);
   put_page(page);
  }
 }
 bitmap_free(live);
 if (buffer)
  kvfree(buffer);
 if (mem)
  dtfs_stage_mem_put(mem);
 spin_lock(&st->lock);
 {
  u32 released = dtfs_stage_release_locked(st, ent);

  dtfs_stage_zombie_locked(st, ent);
  ent->inflight = false;
  atomic_dec(&DTFS_I(inode)->stage_inflight);
  atomic_dec(&st->inflight);
  spin_unlock(&st->lock);
  atomic64_add(released, &st->discarded_bytes);
 }
 dtfs_stage_ent_put(st, ent);
 dtfs_dirty_kick(sbi, 0);
 (void)err;
}

/* Drop a claimed entry without uploading it (epoch move / dead inode). */
static void dtfs_stage_drop(struct dtfs_sb *sbi, struct dtfs_stage_ent *ent,
                            bool epoch)
{
 struct dtfs_stage *st = &sbi->stage;
 u32 released;

 spin_lock(&st->lock);
 released = dtfs_stage_release_locked(st, ent);
 dtfs_stage_zombie_locked(st, ent);
 ent->inflight = false;
 atomic_dec(&DTFS_I(ent->inode)->stage_inflight);
 atomic_dec(&st->inflight);
 spin_unlock(&st->lock);
 if (epoch)
  atomic64_add(released, &st->epoch_drops);
 else
  atomic64_add(released, &st->discarded_bytes);
 dtfs_stage_ent_put(st, ent);
}

/* Drain every staged batch of one inode that overlaps [start, end).  Used by
 * fsync/close so their durability/writeback promises are unchanged: the
 * staged bytes go through the same server-side WRITE acknowledgement as the
 * dirty pages that follow them. */
static int dtfs_stage_sync_inode(struct inode *inode, loff_t start, loff_t end,
                                 unsigned long wait_ms)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_stage *st = &sbi->stage;
 unsigned long deadline = wait_ms ? jiffies + msecs_to_jiffies(wait_ms)
                                  : dtfs_pressure_deadline();
 /* D3 parity: once the node drain is STALLED, a barrier must fail with a
  * retryable errno after drain_sync_fail_ms instead of sleeping out the
  * whole pressure deadline (both-frozen bounded-failure contract). */
 unsigned long stall_deadline =
  jiffies + msecs_to_jiffies(clamp_t(unsigned int,
                                     READ_ONCE(dtfs_drain_sync_fail_ms),
                                     100U, 60000U));
 bool busy;
 int ret;

 if (!READ_ONCE(st->started))
  return 0;
 for (;;) {
  struct dtfs_stage_ent *ent = dtfs_stage_claim(sbi, inode, start, end,
                                                 &busy);

  if (!ent) {
   if (!busy)
    return 0;
   if (time_after_eq(jiffies, deadline) || signal_pending(current) ||
       ((dtfs_drain_stalled(sbi) || dtfs_stage_persist_stall(sbi)) &&
        time_after_eq(jiffies, stall_deadline)))
    return -EBUSY;
   schedule_timeout_interruptible(msecs_to_jiffies(5));
   continue;
  }
  if (READ_ONCE(DTFS_I(inode)->epoch) != READ_ONCE(sbi->claim_epoch)) {
   dtfs_stage_drop(sbi, ent, true);
   continue;
  }
  if (dtfs_inode_unreachable(inode)) {
   dtfs_stage_drop(sbi, ent, false);
   continue;
  }
  ret = dtfs_stage_send(sbi, ent);
  if (!ret) {
   dtfs_stage_complete(sbi, ent);
   continue;
  }
  if (dtfs_stage_retryable(ret)) {
   dtfs_stage_unclaim(sbi, ent);
   if (time_after_eq(jiffies, deadline) || signal_pending(current) ||
       ((dtfs_drain_stalled(sbi) || dtfs_stage_persist_stall(sbi)) &&
        time_after_eq(jiffies, stall_deadline)))
    return ret;
   schedule_timeout_interruptible(msecs_to_jiffies(20));
   continue;
  }
  dtfs_stage_fail(sbi, ent, ret);
  return ret;
 }
}

/* Barrier form (syncfs/umount): upload every staged batch, oldest first,
 * regardless of network idleness.  Retryable failures are left staged and
 * reported to the caller's bounded retry loop. */
static int dtfs_stage_drain_all(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 unsigned long busy_deadline = jiffies + msecs_to_jiffies(1000);
 bool busy;
 int ret;

 if (!READ_ONCE(st->started))
  return 0;
 for (;;) {
  struct dtfs_stage_ent *ent = dtfs_stage_claim(sbi, NULL, 0, LLONG_MAX,
                                                 &busy);

  if (!ent) {
   if (!busy)
    return 0;
   /* Another lane owns the entry: let the caller's bounded retry loop pace
    * us instead of blocking the barrier here. */
   if (time_after_eq(jiffies, busy_deadline) || signal_pending(current))
    return -EBUSY;
   schedule_timeout_interruptible(msecs_to_jiffies(5));
   continue;
  }
  if (READ_ONCE(DTFS_I(ent->inode)->epoch) != READ_ONCE(sbi->claim_epoch)) {
   dtfs_stage_drop(sbi, ent, true);
   continue;
  }
  if (dtfs_inode_unreachable(ent->inode)) {
   dtfs_stage_drop(sbi, ent, false);
   continue;
  }
  ret = dtfs_stage_send(sbi, ent);
  if (!ret) {
   dtfs_stage_complete(sbi, ent);
   continue;
  }
  if (dtfs_stage_retryable(ret)) {
   dtfs_stage_unclaim(sbi, ent);
   /* Bounded failure: leave the batch staged and report the retryable
    * errno; the caller owns the retry pacing (syncfs/umount deadlines). */
   return ret;
  }
  dtfs_stage_fail(sbi, ent, ret);
  return ret;
 }
}

/* Background reservoir lane: upload staged batches oldest-first only while
 * the network has no fresh work (fresh bytes always win), with exponential
 * backoff on transient failures. */
static void dtfs_stage_drain_work(struct work_struct *work)
{
 struct delayed_work *dw = to_delayed_work(work);
 struct dtfs_sb *sbi = container_of(dw, struct dtfs_sb, stage.drain_work);
 struct dtfs_stage *st = &sbi->stage;
 unsigned long deadline = jiffies + DTFS_TIMEOUT;
 bool requeue = false;
 int ret;

 if (!READ_ONCE(st->started) || READ_ONCE(sbi->stopping))
  return;
 if (atomic_xchg(&st->drain_running, 1))
  return;
 dtfs_stage_reap_zombies(sbi);
 if (!READ_ONCE(dtfs_param_stage_nodrain) &&
     !atomic_read(&st->barrier) &&
     time_after_eq(jiffies, READ_ONCE(st->drain_retry_at)) &&
     dtfs_stage_net_idle(sbi)) {
  for (;;) {
   bool busy;
   struct dtfs_stage_ent *ent = dtfs_stage_claim(sbi, NULL, 0, LLONG_MAX,
                                                  &busy);

   if (!ent)
    break;
   /* Bounded run: teardown (started=false is latched before the cancel)
    * and the run deadline stop the lane at the next entry boundary.
    * Without this, cancel_delayed_work_sync joined behind every queued
    * batch, each of which can burn a full RPC deadline on a stalled
    * transport.  The entry is only unclaimed; the stop purge or the next
    * backoff-paced run owns it again. */
   if (READ_ONCE(sbi->stopping) || !READ_ONCE(st->started) ||
       time_after_eq(jiffies, deadline)) {
    dtfs_stage_unclaim(sbi, ent);
    break;
   }
   if (READ_ONCE(DTFS_I(ent->inode)->epoch) !=
       READ_ONCE(sbi->claim_epoch)) {
    dtfs_stage_drop(sbi, ent, true);
    continue;
   }
   if (dtfs_inode_unreachable(ent->inode)) {
    dtfs_stage_drop(sbi, ent, false);
    continue;
   }
   ret = dtfs_stage_send(sbi, ent);
   if (!ret) {
    dtfs_stage_complete(sbi, ent);
    st->drain_backoff_ms = 0;
    continue;
   }
   pr_info_ratelimited("dtfs: staging drain send failed ino=%llu off=%llu len=%u ret=%d queued=%d inflight=%lld\n",
                       (unsigned long long)ent->ino,
                       (unsigned long long)ent->offset, ent->len, ret,
                       atomic_read(&sbi->wb_queued),
                       atomic64_read(&dtfs_pool.wb_inflight_bytes));
   /* A4-C2 (A04 window 8b): this failure IS the stalled send.  The drain's
    * upload blocks in the transport until SO_SNDTIMEO and comes back
    * -EAGAIN (a slot admission failure answers -EAGAIN/-ETIMEDOUT too), and
    * a staged upload never enters the fresh-frame in-flight accounting --
    * so neither dtfs_begin_until nor the in-flight threshold can arm the
    * demotion from it.  Record the stall here and give the trigger its
    * chance immediately; the guard rails (page budget at/near cap, no ack
    * inside the stall window) are evaluated inside. */
   if (ret == -EAGAIN || ret == -ENOBUFS || ret == -ETIMEDOUT) {
    WRITE_ONCE(st->admit_stall_at, jiffies);
    dtfs_stage_stall_demote(sbi);
    /* The drain cannot upload, so no upload will free anything: hand the
     * already-staged clean pages' budget back to admission here (their
     * payload stays readable in the staging area). */
    dtfs_reclaim_clean(sbi->sb, true);
   }
   if (dtfs_stage_retryable(ret) || ret == -EAGAIN || ret == -ESTALE) {
    dtfs_stage_unclaim(sbi, ent);
    unsigned int backoff = st->drain_backoff_ms ? st->drain_backoff_ms * 2
                                                : DTFS_STAGE_RETRY_MIN_MS;

    st->drain_backoff_ms = clamp_t(unsigned int, backoff,
                                   DTFS_STAGE_RETRY_MIN_MS,
                                   DTFS_STAGE_RETRY_MAX_MS);
    WRITE_ONCE(st->drain_retry_at,
               jiffies + msecs_to_jiffies(st->drain_backoff_ms));
    break;
   }
   dtfs_stage_fail(sbi, ent, ret);
  }
 }
 atomic_set(&st->drain_running, 0);
 spin_lock(&st->lock);
 requeue = atomic_read(&st->fifo_count) > 0 || !list_empty(&st->zombies);
 spin_unlock(&st->lock);
 if (requeue && READ_ONCE(st->started) && !READ_ONCE(sbi->stopping))
  mod_delayed_work(system_unbound_wq, &st->drain_work,
                   msecs_to_jiffies(DTFS_STAGE_RETRY_MIN_MS));
}

/* Drop every staged byte (claim epoch moved: the server lost its generation
 * and ino numbers are reused).  Mirrors the H4 page/rcache sweep. */
static void dtfs_stage_purge_all(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_ent *ent, *tmp;
 LIST_HEAD(local);

 if (!READ_ONCE(st->started))
  return;
 spin_lock(&st->lock);
 list_splice_init(&st->fifo, &local);
 atomic_set(&st->fifo_count, 0);
 list_for_each_entry_safe(ent, tmp, &local, node) {
  u32 released;

  list_del_init(&ent->node);
  ent->on_list = false;
  released = dtfs_stage_release_locked(st, ent);
  atomic64_add(released, &st->epoch_drops);
  if (ent->inflight) {
   /* The drain owner finishes the entry; it sees dead/live_bytes == 0. */
   continue;
  }
  if (!ent->zombied) {
   ent->zombied = true;
   list_add_tail(&ent->node, &st->zombies);
  }
 }
 spin_unlock(&st->lock);
 dtfs_stage_kick(sbi, 0);
}

static void dtfs_stage_barrier_begin(struct dtfs_sb *sbi)
{
 if (READ_ONCE(sbi->stage.started))
  atomic_inc(&sbi->stage.barrier);
}

static void dtfs_stage_barrier_end(struct dtfs_sb *sbi)
{
 if (READ_ONCE(sbi->stage.started) && atomic_read(&sbi->stage.barrier) > 0)
  atomic_dec(&sbi->stage.barrier);
}

/* ---- staging directory lifecycle ---- */
static void dtfs_stage_wipe_dir(const char *dir_path, unsigned long deadline)
{
 struct dtfs_disk_dirscan *scan;
 unsigned int i;
 int found;

 scan = kmalloc(sizeof(*scan), GFP_KERNEL);
 if (!scan)
  return;
 for (;;) {
  if (time_after_eq(jiffies, deadline))
   break;
  found = dtfs_disk_collect_names(dir_path, scan);
  if (found <= 0)
   break;
  for (i = 0; i < (unsigned int)found; i++) {
   int ret = dtfs_disk_unlink_at(dir_path, scan->names[i]);

   if (ret == -EISDIR) {
    char *sub = kasprintf(GFP_KERNEL, "%s/%s", dir_path,
                          scan->names[i]);

    if (sub) {
     dtfs_stage_wipe_dir(sub, deadline);
     dtfs_disk_rmdir(sub);
     kfree(sub);
    }
   }
   if (time_after_eq(jiffies, deadline))
    break;
  }
 }
 kfree(scan);
}

static struct dtfs_stage_base *dtfs_stage_base_get(const char *path)
{
 struct dtfs_stage_base *base;

 list_for_each_entry(base, &dtfs_stage_bases, node) {
  if (!strcmp(base->path, path))
   return base;
 }
 base = kzalloc(sizeof(*base), GFP_KERNEL);
 if (!base)
  return NULL;
 base->path = kstrdup(path, GFP_KERNEL);
 if (!base->path) {
  kfree(base);
  return NULL;
 }
 list_add_tail(&base->node, &dtfs_stage_bases);
 return base;
}

static int dtfs_stage_start(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_base *base;
 char *root, *dir;
 u64 cap;
 bool sweep = false;
 int ret;

 spin_lock_init(&st->lock);
 INIT_LIST_HEAD(&st->fifo);
 INIT_LIST_HEAD(&st->zombies);
 if (!sbi->cache_disk.enabled || !sbi->cache_disk.path ||
     !sbi->cache_disk_joined || !sbi->cache_disk_dirty_bytes)
  return 0;
 if (!READ_ONCE(dtfs_pool.disk.running))
  return 0;
 cap = READ_ONCE(dtfs_pool.disk.capacity);
 if (sbi->cache_disk_dirty_bytes == U64_MAX) {
  u64 want = cap / 4;

  if (want > DTFS_STAGE_DEFAULTS_MAX)
   want = DTFS_STAGE_DEFAULTS_MAX;
  if (want < 16ULL << 20)
   want = min_t(u64, cap, 16ULL << 20);
  sbi->cache_disk_dirty_bytes = max_t(u64, want, PAGE_SIZE);
 } else if (sbi->cache_disk_dirty_bytes > cap) {
  sbi->cache_disk_dirty_bytes = cap;
 }
 st->capacity = sbi->cache_disk_dirty_bytes;
 if (!st->capacity)
  return 0;
 root = kasprintf(GFP_KERNEL, "%s/%s", sbi->cache_disk.path,
                  DTFS_STAGE_DIR_NAME);
 if (!root)
  return -ENOMEM;
 dir = kasprintf(GFP_KERNEL, "%s/%016llx", root, sbi->mount_id);
 if (!dir) {
  kfree(root);
  return -ENOMEM;
 }
 if (strlen(dir) >= DTFS_CDISK_PATH_MAX) {
  kfree(dir);
  kfree(root);
  return -EINVAL;
 }
 mutex_lock(&dtfs_stage_global_lock);
 ret = dtfs_disk_mkdir(root);
 if (ret && ret != -EEXIST) {
  mutex_unlock(&dtfs_stage_global_lock);
  pr_err("dtfs: dirty staging dir %s not created (%d)\n", root, ret);
  kfree(dir);
  kfree(root);
  return ret;
 }
 base = dtfs_stage_base_get(sbi->cache_disk.path);
 if (base) {
  base->live++;
  if (!base->swept) {
   /* First staging mount of this module load on this base: staging state
    * is session-scoped, so anything left (earlier load, crash) dies now. */
   sweep = true;
   base->swept = true;
  }
 }
 if (sweep)
  dtfs_stage_wipe_dir(root, jiffies + DTFS_STAGE_STOP_BUDGET);
 if (dtfs_disk_mkdir(dir) == -EEXIST) {
  /* Same-mount-id leftovers are impossible in practice; discard anyway so
   * a remount can never inherit bytes. */
  dtfs_stage_wipe_dir(dir, jiffies + DTFS_STAGE_STOP_BUDGET);
  dtfs_disk_mkdir(dir);
 }
 mutex_unlock(&dtfs_stage_global_lock);
 ret = dtfs_disk_mkdir(dir);
 if (ret && ret != -EEXIST) {
  pr_err("dtfs: dirty staging mount dir %s not created (%d)\n", dir, ret);
  kfree(dir);
  kfree(root);
  return ret;
 }
 strscpy(st->dir_path, dir, sizeof(st->dir_path));
 kfree(dir);
 kfree(root);
 st->wq = alloc_workqueue("dtfs_stage", WQ_UNBOUND | WQ_MEM_RECLAIM, 2);
 if (!st->wq) {
  dtfs_disk_rmdir(st->dir_path);
  st->dir_path[0] = 0;
  return -ENOMEM;
 }
 INIT_DELAYED_WORK(&st->drain_work, dtfs_stage_drain_work);
 st->drain_initialized = true;
 st->started = true;
 pr_info("dtfs: dirty staging dir %s capacity=%llu\n", st->dir_path,
         st->capacity);
 return 0;
}

static void dtfs_stage_stop(struct dtfs_sb *sbi)
{
 struct dtfs_stage *st = &sbi->stage;
 struct dtfs_stage_base *base;
 struct dtfs_stage_ent *ent, *tmp;
 LIST_HEAD(local);

 if (!READ_ONCE(st->started))
  return;
 WRITE_ONCE(st->started, false);
 if (st->drain_initialized)
  cancel_delayed_work_sync(&st->drain_work);
 {
  unsigned long deadline = jiffies + 2 * (unsigned long)DTFS_TIMEOUT;

  while (atomic_read(&st->inflight) > 0 &&
         time_before(jiffies, deadline))
   schedule_timeout_interruptible(msecs_to_jiffies(20));
 }
 if (st->wq) {
  flush_workqueue(st->wq);
  destroy_workqueue(st->wq);
  st->wq = NULL;
 }
 spin_lock(&st->lock);
 list_splice_init(&st->fifo, &local);
 list_splice_init(&st->zombies, &local);
 st->used = 0;
 st->mem_used = 0;
 atomic_set(&st->fifo_count, 0);
 spin_unlock(&st->lock);
 list_for_each_entry_safe(ent, tmp, &local, node) {
  u32 released;

  list_del_init(&ent->node);
  spin_lock(&st->lock);
  released = dtfs_stage_release_locked(st, ent);
  spin_unlock(&st->lock);
  atomic64_add(released, &st->discarded_bytes);
  dtfs_stage_ent_put(st, ent);
 }
 dtfs_stage_wipe_dir(st->dir_path, jiffies + DTFS_STAGE_STOP_BUDGET);
 if (dtfs_disk_rmdir(st->dir_path))
  pr_warn_ratelimited("dtfs: dirty staging dir %s left behind (sweep budget exhausted)\n",
                      st->dir_path);
 mutex_lock(&dtfs_stage_global_lock);
 base = dtfs_stage_base_get(sbi->cache_disk.path);
 if (base && base->live)
  base->live--;
 mutex_unlock(&dtfs_stage_global_lock);
 st->dir_path[0] = 0;
}

static void dtfs_stage_global_exit(void)
{
 struct dtfs_stage_base *base, *tmp;

 mutex_lock(&dtfs_stage_global_lock);
 list_for_each_entry_safe(base, tmp, &dtfs_stage_bases, node) {
  list_del(&base->node);
  kfree(base->path);
  kfree(base);
 }
 mutex_unlock(&dtfs_stage_global_lock);
}

static int dtfs_writepages_actor(struct page *page, struct writeback_control *wbc,
                                 void *data)
{
 struct dtfs_wb_ctx *ctx = data;
 struct inode *inode = page->mapping->host;
 loff_t size = i_size_read(inode);
 loff_t offset = page_offset(page);
 struct dtfs_wb_run *run;
 size_t bytes;
 bool extend = false;
 if (unlikely(ctx->count > ARRAY_SIZE(ctx->pages) ||
              ctx->run_count > DTFS_BATCH_MAX_ITEMS))
  pr_err_ratelimited("dtfs: writeback ctx overflow count=%u runs=%u\n",
                     ctx->count, ctx->run_count);
 if (ctx->stop) {
  /* write_cache_pages already cleared the dirty bit; keep the data for the
   * next flush after backpressure clears. */
  dtfs_redirty_page(page);
  unlock_page(page);
  return 0;
 }
 if (offset >= size) {
  /* Pages beyond EOF carry no data and write_cache_pages already cleared
   * the page's dirty flag.  The mapping's DIRTY mark, however, is only
   * dropped when writeback starts on a clean page (folio_start_writeback);
   * a bare skip would leave mapping_tagged(DIRTY) true forever and every
   * fsync would spin to its EBUSY deadline.  Ride one writeback start/end
   * pair exactly like the normal path. */
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_wb_skip_eof);
  set_page_writeback(page);
  unlock_page(page);
  end_page_writeback(page);
  /* The page no longer belongs to the file; write_cache_pages already
   * dropped its dirty bit, so retire the standing charge too.  The charge
   * is structural for this path (write_cache_pages only hands over pages
   * that were dirty), so this is unconditional: a concurrent wakeup that
   * re-dirtied the page has charged it again and keeps its own byte. */
  dtfs_budget_dirty_sub(DTFS_SB(inode->i_sb)->budget, PAGE_SIZE);
  return 0;
 }
 bytes = min_t(loff_t, PAGE_SIZE, size - offset);
 {
  struct dtfs_sb *wsbi = DTFS_SB(inode->i_sb);
  size_t batch_limit = wsbi->has_data_channel ?
                       ctx->frame_limit :
                       min_t(size_t, ctx->frame_limit, DTFS_MAX_PAYLOAD);

  if (ctx->run_count) {
   /* Single-run DTFS_WRITE(10) may grow up to ctx->frame_limit (4 MiB), while
    * multi-run DTFS_WRITE_BATCH(32) items are capped at DTFS_MAX_PAYLOAD (1 MiB)
    * per item on both dtfs-server and dtfs-clientd. */
   size_t run_cap = ctx->run_count == 1 ? ctx->frame_limit : DTFS_MAX_PAYLOAD;
   size_t total_cap = ctx->run_count == 1 ? ctx->frame_limit : batch_limit;

   run = &ctx->runs[ctx->run_count - 1];
   extend = page->index == run->start + run->pages && bytes == PAGE_SIZE &&
            run->bytes + bytes <= run_cap &&
            ctx->payload + bytes + dtfs_run_overhead(ctx->run_count) <= total_cap;
  }
  if (!extend) {
   if (ctx->run_count &&
       (ctx->run_count >= DTFS_BATCH_MAX_ITEMS ||
        (ctx->run_count == 1 && ctx->runs[0].bytes > DTFS_MAX_PAYLOAD) ||
        ctx->payload + bytes + dtfs_run_overhead(ctx->run_count + 1) > batch_limit)) {
    /* The frame is full.  Park this page under writeback and drop its lock
     * BEFORE the send: no page lock may span the RTT. */
    set_page_writeback(page);
    unlock_page(page);
    get_page(page);
    dtfs_wb_flush_ctx(inode, ctx);
    if (ctx->stop) {
     dtfs_redirty_page(page);
     end_page_writeback(page);
     put_page(page);
     return 0;
    }
    run = &ctx->runs[ctx->run_count++];
    run->start = page->index;
    run->pages = 0;
    run->first = ctx->count;
    run->bytes = 0;
    ctx->pages[ctx->count++] = page;
    run->pages++;
    run->bytes += bytes;
    ctx->payload += bytes;
    if (ctx->count == ARRAY_SIZE(ctx->pages))
     dtfs_wb_flush_ctx(inode, ctx);
    return 0;
   }
   run = &ctx->runs[ctx->run_count++];
   run->start = page->index;
   run->pages = 0;
   run->first = ctx->count;
   run->bytes = 0;
  }
 }
 /* Page lock must never span the RTT: flag writeback, unlock, send later. */
 set_page_writeback(page);
 unlock_page(page);
 get_page(page);
 ctx->pages[ctx->count++] = page;
 run->pages++;
 run->bytes += bytes;
 ctx->payload += bytes;
 if (ctx->count == ARRAY_SIZE(ctx->pages))
  dtfs_wb_flush_ctx(inode, ctx);
 return 0;
}
/* 6.8 的 write_cache_pages 以 folio 回调驱动；保留页级实现，两个薄包装即可。 */
static int dtfs_writepages_folio_actor(struct folio *folio, struct writeback_control *wbc, void *data)
{
 return dtfs_writepages_actor(&folio->page, wbc, data);
}
static int dtfs_writepage(struct page *page, struct writeback_control *wbc);
static int dtfs_reclaim_writepage_folio(struct folio *folio, struct writeback_control *wbc, void *data)
{
 return dtfs_writepage(&folio->page, wbc);
}
/* Aggregate dirty pages into <=1 MiB frames: one contiguous run rides a
 * single DTFS_WRITE, disjoint 4K pages ride one WRITE_BATCH(32) with up to 32
 * records.  A full frame is sent when a limit or the iteration ends. */
static int dtfs_writepages(struct address_space *mapping, struct writeback_control *wbc)
{
 struct dtfs_wb_ctx *ctx;
 int ret;
 /* Reclaim may never do network I/O: route it through ->writepage, which
  * redirties and defers to the dirty-age worker. */
 if (wbc->for_reclaim)
  return write_cache_pages(mapping, wbc, dtfs_reclaim_writepage_folio, NULL);
 /* K-P1-2: preempt any 2ms journal coalescing delay immediately when this
  * inode still has an unsynced J_CREATE so dtfs-clientd doesn't hit ENOENT
  * CommitDataBatch retries on stateless writes. */
 dtfs_journal_kick_for_inode(DTFS_SB(mapping->host->i_sb), mapping->host);
 /* The page vector is too large for contiguous kmalloc under fragmentation. */
 ctx = kvzalloc(sizeof(*ctx), GFP_NOFS | __GFP_NOWARN);
 if (!ctx)
  return write_cache_pages(mapping, wbc, dtfs_reclaim_writepage_folio, NULL);
 /* W2: resolve the frame ceiling once per collection.  Without the server
  * grant this is the legacy 1 MiB and the aggregation below is exactly the
  * historical one. */
 ctx->frame_limit = dtfs_wb_frame_max(DTFS_SB(mapping->host->i_sb));
 /* G11 W4: the periodic dirty worker is a background flush (filemap_
  * fdatawrite passes WB_SYNC_ALL, but that is not a user barrier).  Let it
  * use the bounded async frame pipeline (DTFS_WB_QUEUE_MAX queued,
  * DTFS_WB_MAX_ACTIVE in flight) instead of inline serial submission, so
  * one inode's drain is pipelined rather than one RTT per frame.  Real
  * barriers (fsync/syncfs/umount) never carry the marker and stay
  * synchronous. */
 {
  struct dtfs_inode *sdi = DTFS_I(mapping->host);

  ctx->sync = wbc->sync_mode == WB_SYNC_ALL &&
              !atomic_read(&sdi->wb_background);
  /* G11 W2: divert dirty frames to the disk staging area only on a
   * background writeback lane.  That is not just our dirty worker: the
   * kernel's own flusher (wb_workfn, WB_SYNC_NONE) also writes back dirty
   * inodes once the host dirty thresholds are crossed, and refusing it
   * here fed the dirty tail to the network lane instead -- with a frozen
   * peer those frames park in a 30 s failing send (writeback-tagged and
   * therefore unstaged), which is the A04 window-9 wedge (whole tail
   * resisting demotion while staged/dirty stayed constant).  Sync barriers
   * stay excluded, and reclaim contexts (PF_MEMALLOC) must never write to
   * the cache disk from inside reclaim. */
  ctx->stage = dtfs_stage_absorb(DTFS_SB(mapping->host->i_sb),
                                 mapping->host,
                                 atomic_read(&sdi->wb_background) ||
                                 (wbc->sync_mode == WB_SYNC_NONE &&
                                  !(current->flags & PF_MEMALLOC)));
 }
 /* G11 W7 (thaw recovery): a fresh frame of an inode that still holds
  * staged (older) bytes must not be collected at all.  Handing its pages
  * to the actor clears their dirty bits, and the per-frame backstop's
  * re-dirty then goes through dirty_folio's staging cancel -- destroying
  * the staged slots and re-dirtying the pages, a cancel/re-stage churn
  * that keeps wb_inflight non-zero and starves the drain lane's net-idle
  * gate forever (real node: thaw never recovered, 488 s no-ack).  Leaving
  * the pages dirty lets the worker retry once the staged batch drained;
  * barriers get -EAGAIN and their retry loop owns the pacing.
  *
  * A04 window 10 (real-node ram-pressure): that reasoning only covers
  * frames bound for the network lane.  When the staging lane has already
  * absorbed this writeback lane (ctx->stage from a demotion window), the
  * frame is published behind the inode's pending entries and the FIFO
  * still uploads the older staged bytes first, so the send order holds.
  * Refusing to collect anyway left the dirty tail of an inode with a
  * jammed staged batch neither sendable nor stageable while the page
  * budget stayed pinned at its cap: real node froze at 140 MB dirty /
  * 240 MB staged / EBUSY for the rest of the ram-pressure leg, and the
  * same signature reproduces in the VM when the wb queue is empty
  * (queued=0 / dirty_inodes=1 / staged constant).  Stage the tail
  * instead; dtfs_stage_flush_fallback still keeps the pages dirty when
  * the staging lane itself cannot take the frame. */
 if (dtfs_stage_order_blocked(mapping->host) && !ctx->stage) {
  atomic64_inc(&DTFS_SB(mapping->host->i_sb)->stage.order_defers);
  kvfree(ctx);
  return wbc->sync_mode == WB_SYNC_ALL ? -EAGAIN : 0;
 }
 ret = write_cache_pages(mapping, wbc, dtfs_writepages_folio_actor, ctx);
 dtfs_wb_flush_ctx(mapping->host, ctx);
 dtfs_mtime_flush(mapping->host, wbc->sync_mode == WB_SYNC_NONE);
 if (!ret)
  ret = ctx->error;
 kvfree(ctx);
 return ret;
}
/* Single-page entry for callers that bypass ->writepages (vmscan, migration). */
static int dtfs_writepage(struct page *page, struct writeback_control *wbc)
{
 struct inode *inode = page->mapping->host;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 loff_t size = i_size_read(inode), offset = page_offset(page);
 size_t bytes;
 int ret;
 if (offset >= size) {
  unlock_page(page);
  /* The caller cleared the dirty bit; the page belongs to no live file
   * range, so its standing charge retires here. */
  if (!PageDirty(page))
   dtfs_budget_dirty_sub(sbi->budget, PAGE_SIZE);
  return 0;
 }
 if (wbc->for_reclaim) {
  /* Reclaim context: never send, never pace (a pause here would stall
   * kswapd and can hang the node).  Redirty and let the worker do it. */
  dtfs_redirty_page(page);
  unlock_page(page);
  dtfs_dirty_kick(sbi, 0);
  return 0;
 }
 dtfs_mtime_flush(inode, wbc->sync_mode == WB_SYNC_NONE);
 bytes = min_t(loff_t, PAGE_SIZE, size - offset);
 set_page_writeback(page);
 unlock_page(page);
 if (dtfs_stage_order_blocked(inode)) {
  /* A staged (older) batch of this inode owns its upload order; keep the
   * page for the next round (fsync's sync path retries). */
  dtfs_redirty_page(page);
  end_page_writeback(page);
  atomic64_inc(&sbi->stage.order_defers);
  dtfs_dirty_kick(sbi, 0);
  return wbc->sync_mode == WB_SYNC_ALL ? -EAGAIN : 0;
 }
  u32 dhash = 0;
  bool dhashed = false;
  if (dtfs_dedup_elide(inode, &page, 1, offset, bytes, &dhash, &dhashed)) {
   ret = 0;
  } else {
   ret = dtfs_submit_pages(inode, &page, 1, page->index, bytes);
   if (dtfs_wb_inode_gone(inode, ret))
    ret = 0;
   else if (!ret) {
    dtfs_dedup_record(inode, &page, 1, offset, bytes, dhash, dhashed);
   }
  }
 if (ret) {
  dtfs_redirty_page(page);
  if (dtfs_wb_retryable(ret)) {
   if (wbc->sync_mode != WB_SYNC_ALL)
    ret = 0;
  } else {
   mapping_set_error(inode->i_mapping, ret);
  }
 } else {
  /* The frame completed (sent, dedup-elided or intentionally dropped):
   * retire this page's standing charge exactly as dtfs_wb_finish() does
   * for the batch path (this lane never rides a finish). */
  dtfs_budget_dirty_sub(sbi->budget, PAGE_SIZE);
 }
 end_page_writeback(page);
 return ret;
}
/* POSIX declares the data of an unlinked file dead once the last open file
 * describing it is gone: nobody can read it again, so writing its dirty
 * pages to the server is pure cost — and at a full server those retries can
 * hold an unmount for the whole server-side zombie grace.  The inode is
 * unreachable when it has no name, no open file anywhere on this client
 * (open_refs, counted per struct file) and no dentry alias (overlayfs keeps
 * aliases of copy-up sources, so an i_dentry entry means someone may still
 * re-open it by inode).  All three conditions matter: with no fd left the
 * inode cannot even be re-linked (linkat(AT_EMPTY_PATH) needs one), and a
 * negative dentry state means no new open can find it. */
static bool dtfs_inode_unreachable(struct inode *inode)
{
 bool unreachable;

 if (READ_ONCE(inode->i_nlink) != 0)
  return false;
 if (atomic_read(&DTFS_I(inode)->open_refs) != 0)
  return false;
 spin_lock(&inode->i_lock);
 unreachable = inode->i_nlink == 0 && hlist_empty(&inode->i_dentry);
 spin_unlock(&inode->i_lock);
 return unreachable;
}
/* Dirty-inode tracking is what bounds writeback lag: every first dirtied page
 * links its inode (holding one reference) and schedules the 1 s worker.  The
 * list reference is what keeps a dirty inode from being evicted under us. */
/* Reference first (P0 fix): a folio may become dirty only when this inode is
 * on the dirty list, whose reference keeps it from being evicted under the
 * page. Before this fix the order was filemap_dirty_folio() then igrab(); a
 * last reference dying in between left a dirty folio whose inode could never
 * be tracked ("listed=0 + I_DIRTY_PAGES", the P0 vmcore shape). Returns
 * false only when the inode is on the destroying edge and cannot be tracked;
 * callers must then refuse to dirty and enter the unload-unsafe state. */
static int dtfs_dirty_track(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 bool queued = false;

 if (READ_ONCE(di->dirty_listed) && !READ_ONCE(sbi->dirty_closed))
  return 1;
 spin_lock(&sbi->dirty_lock);
 if (READ_ONCE(sbi->dirty_closed)) {
  /* Final teardown already spliced the list: a page dirtied now (a writeback
   * job redirtying a retryable error after the drain) must not re-link and
   * leak a reference across put_super. Deterministic discard, not fatal. */
  spin_unlock(&sbi->dirty_lock);
  return -ESHUTDOWN;
 }
 if (!di->dirty_listed) {
  if (!igrab(inode)) {
   /* I_FREEING/I_CLEAR: a dirty folio here would be untracked forever. */
   spin_unlock(&sbi->dirty_lock);
   return 0;
  }
  WRITE_ONCE(di->dirty_listed, true);
  di->dirty_warned = false;
  di->dirty_since = jiffies;
  /* A06-C2: only tighten an already-established oldest; when it is 0 the
    * stats reader re-derives it from a bounded list prefix, because a fresh
    * link cannot know whether older entries are still listed. */
  if (sbi->dirty_oldest_since &&
      time_before(di->dirty_since, sbi->dirty_oldest_since))
   sbi->dirty_oldest_since = di->dirty_since;
  list_add_tail(&di->dirty_node, &sbi->dirty_inodes);
  sbi->dirty_count++;
  queued = true;
 }
 spin_unlock(&sbi->dirty_lock);
 /* dispatch_stop only stops scheduling new worker rounds (shutdown is
  * draining the list by hand): the page must still be tracked, or a
  * writeback job that redirties during teardown would leave an inode with
  * dirty pages outside the list and the umount barrier would declare a
  * false "clean". */
 if (queued && !READ_ONCE(sbi->dirty_dispatch_stop))
  /* Sharded arm: never postpone a pending worker, so a steady stream of
  * newly dirtied inodes cannot push the 1 s deadline out forever. */
  dtfs_dirty_arm(sbi, sbi->dirty_age);
 return 1;
}
static bool dtfs_dirty_folio(struct address_space *mapping, struct folio *folio)
{
 struct inode *inode = mapping->host;

 if (S_ISREG(inode->i_mode)) {
  int tracked = READ_ONCE(dtfs_param_dirty_track_fail) ? 0
                                                        : dtfs_dirty_track(inode);

  if (tracked < 0) {
   /* Teardown closed the list: drop the dirty deterministically. */
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_dirty_closed);
   return false;
  }
  if (!tracked) {
   /* The inode is on the destroying edge (or the test injection fired):
    * never create a dirty folio we cannot track. The write may already
    * have been acknowledged above us (->dirty_folio has no error channel),
    * so the honest answer is fatal: poison the mapping and demand an
    * unload-unsafe teardown (self-pin lands with the unload gate). */
   atomic64_inc(&DTFS_SB(inode->i_sb)->ev_dirty_noigrab);
   mapping_set_error(mapping, -EIO);
   dtfs_mark_unload_unsafe(DTFS_SB(inode->i_sb),
                           READ_ONCE(dtfs_param_dirty_track_fail) ?
                            "dirty_folio_track_test" : "dirty_folio_track",
                           inode->i_ino);
   return false;
  }
 }
 {
  struct dtfs_inode *di = DTFS_I(inode);
  bool ret = filemap_dirty_folio(mapping, folio);

  /* A mmap write changed the content: bump the generation so every rcache
   * entry fetched before it is rejected (write_end bumps for write(2)). */
  if (ret && S_ISREG(inode->i_mode)) {
   atomic64_inc(&di->write_gen);
   /* G11 W2: the page now carries newer bytes than any staged copy of it.
    * G11 W7: only real content writes may cancel the staged slot; the
    * bookkeeping re-dirties (order-gate defer, failed-frame redirty,
    * reclaim/stop) run under stage_no_cancel and keep the staged batch
    * alive -- cancelling them cancel/re-stages in a loop and the drain
    * lane starves (thaw never recovered). */
   if (!atomic_read(&di->stage_no_cancel))
    dtfs_stage_cancel_page(inode, folio->index);
  }

  /* D3: a newly dirtied page enters the node-wide dirty signal. */
  if (ret) {
   struct dtfs_sb *dsbi = DTFS_SB(inode->i_sb);
   s64 mdirty = 0;

   if (dsbi->budget) {
    WRITE_ONCE(dsbi->budget->last_write_jiffies, jiffies);
    if (atomic_cmpxchg(&dsbi->budget->writer_leased, 0, 1) == 0)
     atomic_inc(&dtfs_pool.active_writers);
    mdirty = atomic64_add_return(PAGE_SIZE, &dsbi->budget->dirty_bytes);
   }
   atomic64_add(PAGE_SIZE, &dtfs_pool.dirty_bytes);
   /* W4: proactively wake async writeback once mount dirty crosses 50% of
    * fair_dirty_cap instead of waiting out the 1000 ms dirty_age timer. */
   if (mdirty > 0) {
    u64 high = dtfs_dirty_high_bytes(dsbi);
    u64 kick_gran = max_t(u64, dtfs_wb_frame_max(dsbi), 256ULL << 10);

    if ((u64)mdirty >= high && ((u64)mdirty & (kick_gran - 1)) == 0)
     dtfs_dirty_kick_all(dsbi);
    else if ((u64)mdirty >= high / 2 && ((u64)mdirty & (kick_gran - 1)) == 0)
     dtfs_dirty_kick(dsbi, 0);
   }
   /* Feature 1: the first dirtying write invalidates the digest cache;
    * the producer re-arms once the inode settles again.  The server-side
    * xattr invalidation is authoritative and lives in the server lane. */
   if (S_ISREG(inode->i_mode))
    dtfs_digest_local_drop(inode);
  }

  /* I2 window (P0-A review): between the link above and this folio turning
   * DIRTY, the dirty worker may pop the entry, observe a still-clean
   * mapping and iput it. Re-check now that the tag is set: a DIRTY folio
   * must never stay untracked (that is the listed=0 shape the A fix
   * removes). track() is idempotent under dirty_lock and a no-op when the
   * worker already re-listed the inode. */
  smp_mb();
  if (S_ISREG(inode->i_mode) && !READ_ONCE(di->dirty_listed)) {
   int again = dtfs_dirty_track(inode);

   if (again < 0)
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_dirty_closed);
   else if (!again) {
    atomic64_inc(&DTFS_SB(inode->i_sb)->ev_dirty_noigrab);
    mapping_set_error(mapping, -EIO);
    dtfs_mark_unload_unsafe(DTFS_SB(inode->i_sb), "dirty_folio_relink",
                            inode->i_ino);
   }
  }
  return ret;
 }
}
static void dtfs_dirty_work(struct work_struct *work)
{
 struct dtfs_dirty_worker *dw = container_of(to_delayed_work(work),
                                             struct dtfs_dirty_worker, work);
 struct dtfs_sb *sbi = dw->sbi;
 struct dtfs_inode *di;
 unsigned int budget;
 unsigned long defer_next = 0;
 unsigned long run_deadline = jiffies + DTFS_TIMEOUT;
 bool requeue = false;
 if (READ_ONCE(sbi->stopping))
  return;
 /* Take inodes off the global list one at a time, under dirty_lock.  The old
  * design spliced the whole list into a private list and cleared
  * dirty_listed for every entry; a concurrent set_page_dirty() then saw
  * dirty_listed == false and re-linked a node that was still on the private
  * list, corrupting both lists.  That could lose (or double-drop) the list's
  * inode reference, and a later iput() of an already evicted inode hit
  * fs/inode.c's BUG_ON(inode->i_state & I_CLEAR) - the 2026-11-11 crash.
  * Now a node is only ever on one list: while it is off the list the worker
  * owns its reference; a concurrent add takes its own reference.
  *
  * D3: the round is bounded by the entries present at its start and one
  * inode's transient failure only defers that inode (100 ms doubling, capped
  * at 2 s).  The old shape broke the whole round on the first retryable
  * error, so 26,806 dirty inodes at a backed-up server drained at ~1
  * inode/s -- the stall the field incident showed. */
 spin_lock(&sbi->dirty_lock);
 budget = sbi->dirty_count;
 spin_unlock(&sbi->dirty_lock);
 if (!budget)
  return;
 while (budget--) {
  struct inode *inode;
  int flushed = 0;
  bool again = false;
  /* The umount barrier flushes the rest itself; exit promptly so its
   * cancel_delayed_work_sync does not wait behind a long RPC run.  The run
   * deadline gives a stalled (not yet umounting) transport the same bound:
   * the untouched entries stay on the global list, so re-arming the shard
   * after dirty_age continues the round where it stopped. */
  if (READ_ONCE(sbi->umounting))
   break;
  if (time_after_eq(jiffies, run_deadline)) {
   requeue = true;
   break;
  }
  spin_lock(&sbi->dirty_lock);
  if (list_empty(&sbi->dirty_inodes)) {
   spin_unlock(&sbi->dirty_lock);
   break;
  }
  di = list_first_entry(&sbi->dirty_inodes, struct dtfs_inode, dirty_node);
  list_del_init(&di->dirty_node);
  WRITE_ONCE(di->dirty_listed, false);
  if (di->dirty_since == sbi->dirty_oldest_since)
   sbi->dirty_oldest_since = 0;
  sbi->dirty_count--;
  spin_unlock(&sbi->dirty_lock);
  inode = &di->vfs;
  /* Backed-off inode: re-list it and move on to the next entry. */
  if (time_before(jiffies, READ_ONCE(di->wb_defer_until))) {
   atomic64_inc(&dtfs_pool.wb_defer_skips);
   if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY)) {
    bool relisted_here = false;

    spin_lock(&sbi->dirty_lock);
    if (!di->dirty_listed) {
     WRITE_ONCE(di->dirty_listed, true);
     if (sbi->dirty_oldest_since &&
         time_before(di->dirty_since, sbi->dirty_oldest_since))
      sbi->dirty_oldest_since = di->dirty_since;
     list_add_tail(&di->dirty_node, &sbi->dirty_inodes);
     sbi->dirty_count++;
     relisted_here = true;
    }
    spin_unlock(&sbi->dirty_lock);
    /* Ownership rule (same as the flush path): the worker's own reference
     * only stays with the list when THIS call re-linked the inode.  A
     * concurrent set_page_dirty() that re-listed it took its own reference,
     * so the worker's must be dropped here -- keeping it leaked one inode
     * per backed-off pop (the W9 BUSYINO i_count growth). */
    if (!relisted_here)
     iput(inode);
    if (!defer_next ||
        time_before(READ_ONCE(di->wb_defer_until), defer_next))
     defer_next = READ_ONCE(di->wb_defer_until);
    requeue = true;
   } else {
    di->wb_defer_until = 0;
    di->wb_fail_count = 0;
    iput(inode);
   }
   continue;
  }
  di->wb_defer_until = 0;
  if (dtfs_inode_unreachable(inode)) {
   /* Dead data (see dtfs_inode_unreachable): drop it locally instead of
    * chasing server space that the unlink has not released yet.  The same
    * holds for any staged copy of it. */
   dtfs_stage_cancel_range(inode, 0, LLONG_MAX);
   truncate_inode_pages(inode->i_mapping, 0);
   atomic64_inc(&sbi->ev_wb_dropped_unlinked);
   di->wb_fail_count = 0;
  } else if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY)) {
   if (time_after_eq(jiffies, di->dirty_since + sbi->dirty_hard_line) &&
       !di->dirty_warned) {
    di->dirty_warned = true;
    pr_warn_ratelimited("dtfs: inode %lu dirty past %ums hard line\n",
                        inode->i_ino, (unsigned int)DTFS_DIRTY_HARD_LINE_MS);
   }
   /* G11 W2: this async lane is the only caller allowed to divert pages to
    * the disk staging area (dtfs_stage_absorb checks the marker). */
   atomic_inc(&di->wb_background);
   flushed = filemap_fdatawrite(inode->i_mapping);
   atomic_dec(&di->wb_background);
   if (flushed && dtfs_wb_retryable(flushed)) {
    /* Transient backpressure: defer this inode only -- the rest of the
     * dirty set keeps draining in this same round. */
    unsigned int fails = min(di->wb_fail_count + 1, 5U);

    di->wb_fail_count = fails;
    di->wb_defer_until = jiffies +
     msecs_to_jiffies(min(100U << min(fails - 1, 4U), 2000U));
    if (!defer_next || time_before(di->wb_defer_until, defer_next))
     defer_next = di->wb_defer_until;
   } else if (flushed) {
    unsigned int fails = min(di->wb_fail_count + 1, 5U);

    di->wb_fail_count = fails;
    di->wb_defer_until = jiffies + msecs_to_jiffies(2000U);
    if (!defer_next || time_before(di->wb_defer_until, defer_next))
     defer_next = di->wb_defer_until;
   } else {
    di->wb_fail_count = 0;
   }
  } else {
   di->wb_fail_count = 0;
  }
  if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY)) {
   spin_lock(&sbi->dirty_lock);
   if (!di->dirty_listed) {
    WRITE_ONCE(di->dirty_listed, true);
    if (sbi->dirty_oldest_since &&
        time_before(di->dirty_since, sbi->dirty_oldest_since))
     sbi->dirty_oldest_since = di->dirty_since;
    list_add_tail(&di->dirty_node, &sbi->dirty_inodes);
    sbi->dirty_count++;
    again = true;
   }
   spin_unlock(&sbi->dirty_lock);
   if (again) {
    atomic64_inc(&sbi->ev_dirty_relist);
    requeue = true;
   } else
    iput(inode); /* A concurrent set_page_dirty() re-listed it with its own reference. */
  } else {
   iput(inode);
  }
 }
 if (requeue && !READ_ONCE(sbi->dirty_dispatch_stop)) {
  unsigned long delay = sbi->dirty_age;

  if (!defer_next &&
      dtfs_mount_dirty_pending_bytes(sbi) >= dtfs_dirty_high_bytes(sbi))
   delay = 0;
  else if (!defer_next &&
           dtfs_mount_dirty_pending_bytes(sbi) >= dtfs_dirty_low_bytes(sbi))
   delay = sbi->wb_frame_bytes > DTFS_MAX_PAYLOAD ?
           max_t(unsigned long, 1UL, msecs_to_jiffies(4)) : 0;
  else if (defer_next && time_before(defer_next, jiffies + delay))
   delay = max_t(unsigned long, 1, defer_next - jiffies);
  queue_delayed_work(system_unbound_wq, &dw->work, delay);
 }
}
/* Flush every tracked dirty inode; sync_fs waits for writeback completion. */
static int dtfs_flush_dirty(struct super_block *sb, bool wait)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 int pass, ret = 0;
 /* Same ownership rule as dtfs_dirty_work: entries are taken off the global
  * list one at a time under dirty_lock, so a concurrent set_page_dirty()
  * never relinks a node that is still private to the flusher.  Each pass
  * drains the entries present at its start; re-listed inodes are revisited
  * by the next pass, and the pass bound keeps a busy writer from pinning
  * sync_fs/umount forever. */
 for (pass = 0; pass < 4; pass++) {
  unsigned int budget;
  bool again = false;
  spin_lock(&sbi->dirty_lock);
  budget = sbi->dirty_count;
  spin_unlock(&sbi->dirty_lock);
  if (!budget)
   break;
  while (budget--) {
   struct dtfs_inode *di;
   struct inode *inode;
   int flushed;
   spin_lock(&sbi->dirty_lock);
   if (list_empty(&sbi->dirty_inodes)) {
    spin_unlock(&sbi->dirty_lock);
    break;
   }
   di = list_first_entry(&sbi->dirty_inodes, struct dtfs_inode, dirty_node);
   list_del_init(&di->dirty_node);
   di->dirty_listed = false;
   if (di->dirty_since == sbi->dirty_oldest_since)
    sbi->dirty_oldest_since = 0;
   sbi->dirty_count--;
   spin_unlock(&sbi->dirty_lock);
   inode = &di->vfs;
   if (dtfs_inode_unreachable(inode)) {
    /* Unlinked and unreachable: no barrier can observe this data, so drop
     * it instead of making sync_fs/umount wait out the server's zombie
     * grace at a full budget. */
    truncate_inode_pages(inode->i_mapping, 0);
    atomic64_inc(&sbi->ev_wb_dropped_unlinked);
   } else if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY)) {
    flushed = filemap_fdatawrite(inode->i_mapping);
    if (wait && !flushed)
     flushed = filemap_fdatawait(inode->i_mapping);
    if (flushed && !ret)
     ret = flushed;
   }
   if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY)) {
    bool relisted = false;
    spin_lock(&sbi->dirty_lock);
    if (!di->dirty_listed) {
     di->dirty_listed = true;
     if (sbi->dirty_oldest_since &&
         time_before(di->dirty_since, sbi->dirty_oldest_since))
      sbi->dirty_oldest_since = di->dirty_since;
     list_add_tail(&di->dirty_node, &sbi->dirty_inodes);
     sbi->dirty_count++;
     relisted = true;
     again = true;
    }
    spin_unlock(&sbi->dirty_lock);
    if (!relisted)
     iput(inode); /* Re-listed concurrently with its own reference. */
   } else {
    iput(inode);
   }
  }
  if (!again)
   break;
 }
 return ret;
}
/* True while any tracked inode still has dirty pages.  sync_fs uses this to
 * refuse to report success after a writeback round that only redirtied. */
static bool dtfs_dirty_pending(struct super_block *sb)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct dtfs_inode *di;
 bool dirty = false;
 spin_lock(&sbi->dirty_lock);
 list_for_each_entry(di, &sbi->dirty_inodes, dirty_node) {
  if (mapping_tagged(di->vfs.i_mapping, PAGECACHE_TAG_DIRTY)) {
   dirty = true;
   break;
  }
 }
 spin_unlock(&sbi->dirty_lock);
 return dirty;
}
/* A06-C2 product counter (oldest_dirty_age_ms): milliseconds since the
 * OLDEST inode on the dirty list was first marked dirty in its current
 * episode.  The write path only tightens the cached stamp on link/re-list
 * (O(1)); the entry that carried the stamp invalidates the cache when it is
 * popped, and the (rare) stats read re-derives the minimum from a bounded
 * prefix of the FIFO list -- never an all-inode scan, even at 10^5 dirty
 * inodes.  The re-listed entry case heals exactly: its old stamp is smaller
 * than the cached value and the next re-link tightens it.  0 = nothing
 * dirty. */
#define DTFS_DIRTY_OLDEST_SCAN 4096U
static u64 dtfs_dirty_oldest_age_ms(struct dtfs_sb *sbi)
{
 struct dtfs_inode *di;
 unsigned long oldest;
 unsigned int scanned = 0;

 spin_lock(&sbi->dirty_lock);
 if (!sbi->dirty_count) {
  sbi->dirty_oldest_since = 0;
  spin_unlock(&sbi->dirty_lock);
  return 0;
 }
 if (!sbi->dirty_oldest_since) {
  /* The inode that carried the cached oldest drained: re-derive from the
   * head of the list (links append in dirty order). */
  list_for_each_entry(di, &sbi->dirty_inodes, dirty_node) {
   if (!sbi->dirty_oldest_since ||
       time_before(di->dirty_since, sbi->dirty_oldest_since))
    sbi->dirty_oldest_since = di->dirty_since;
   if (++scanned >= DTFS_DIRTY_OLDEST_SCAN)
    break;
  }
 }
 oldest = sbi->dirty_oldest_since;
 spin_unlock(&sbi->dirty_lock);
 return jiffies_to_msecs(jiffies - oldest);
}
static int dtfs_write_begin(struct file *file, struct address_space *mapping,
 loff_t pos, unsigned int len, struct page **pagep, void **fsdata)
{
 struct dtfs_sb *sbi = DTFS_SB(mapping->host->i_sb);
 struct page *page;
 unsigned long budget_deadline = dtfs_pressure_deadline();
 bool direct = !!(file->f_flags & O_DIRECT);
 /* G11 W5 (A04-C3): cap one buffered write_begin's total wait (admission is
  * included because it runs under this same deadline) so a foreground write
  * stays bounded well inside the gate's 150 s window even when the drain
  * never declares STALLED. */
 {
  unsigned long cap = jiffies + msecs_to_jiffies(clamp_t(uint,
       READ_ONCE(dtfs_dirty_write_fail_ms), 1000U, 600000U));

  if (time_after(budget_deadline, cap))
   budget_deadline = cap;
 }
 bool fast_reclaim_done = false;
 unsigned long pressure_start = jiffies;
 unsigned int sleep_ms = DTFS_BUDGET_SLEEP_MIN_MS;
 bool waited = false;
 int ret;
 this_cpu_inc(sbi->hot->write_begin);
 /* D3: buffered writes pass the adaptive watermark/ingress admission.
  * O_DIRECT never does (A1 red line: direct writes return without waiting
  * on the local cache); it also never enters dtfs_budget_wait below -- one
  * non-blocking forced reclaim, then a retryable -EAGAIN. */
 if (!direct) {
  ret = dtfs_hard_dirty_admit(sbi, PAGE_SIZE);
  if (ret)
   return ret;
  ret = dtfs_dirty_admit(sbi);
  if (ret)
   return ret;
 }
 /* Zero synchronous RPC by construction: the writeback handle is prepared
  * eagerly at open/create and, when missing, opened by the writeback worker
  * (dtfs_wb_ensure by ino).  write(2) itself never talks to the server. */
 for (;;) {
  page = grab_cache_page_write_begin(mapping, pos >> PAGE_SHIFT);
  if (!page)
   return -ENOMEM;
  ret = PagePrivate(page) ? 0 :
        dtfs_page_try_reserve_floor(page,
         direct ? dtfs_pool_meta_floor()
                : dtfs_pool_meta_floor() + dtfs_direct_floor());
  if (ret >= 0)
   break;
  /* Budget backpressure is waited out with the page lock released: the
   * writeback worker must be able to lock dirty pages, otherwise admission
   * and writeback would wait on each other. */
  unlock_page(page);
  put_page(page);
  if (direct) {
   /* O_DIRECT red line: no sleep, no budget wait.  One non-blocking forced
    * eviction of clean pages, then succeed or return retryable -EAGAIN. */
   if (!fast_reclaim_done) {
    fast_reclaim_done = true;
    dtfs_dirty_kick_all(sbi);
    dtfs_reclaim_clean(sbi->sb, true);
    continue;
   }
   dtfs_dirty_kick_all(sbi);
   atomic64_inc(&dtfs_pool.direct_admit_busy);
   return -EAGAIN;
  }
  waited = true;
  /* D3/W5 bounded fallback: a STALLED drain -- or a parked staging persist
   * lane (G11 W5: dm-suspended cache disk) -- cannot admit the page by
   * waiting (the old shape slept the full 120 s pressure deadline here).
   * One forced reclaim, then a retryable -EBUSY. */
  {
   bool persist_stall = dtfs_stage_persist_stall(sbi);

   if (dtfs_drain_stalled(sbi) || persist_stall) {
    if (!fast_reclaim_done) {
     fast_reclaim_done = true;
     dtfs_reclaim_clean(sbi->sb, true);
     continue;
    }
    if (persist_stall)
     atomic64_inc(&sbi->ev_write_stall_busy);
    else
     atomic64_inc(&dtfs_pool.admit_fast_busy);
    dtfs_pressure_note_wait(sbi, pressure_start);
    return -EBUSY;
   }
  }
  dtfs_pressure_maybe_report(sbi, DTFS_PRESSURE_WRITE, pressure_start, PAGE_SIZE);
  {
   ktime_t bw0 = ktime_get();

   ret = dtfs_budget_wait(sbi, budget_deadline, &sleep_ms);
   atomic64_add(ktime_to_ns(ktime_sub(ktime_get(), bw0)),
                &sbi->ev_write_budget_ns);
  }
  if (ret) {
   dtfs_pressure_report(sbi, DTFS_PRESSURE_WRITE,
                        jiffies_to_msecs(jiffies - pressure_start), PAGE_SIZE);
   dtfs_pressure_note_wait(sbi, pressure_start);
   return ret;
  }
 }
 if (waited)
  dtfs_pressure_note_wait(sbi, pressure_start);
 ret = 0;   /* 1/0 from the reserve loop is ownership, not an error code */
 if (!PageUptodate(page)) {
  bool full_page = !offset_in_page(pos) && len == PAGE_SIZE;
  /* A page starting at or past EOF has no stored content at all: every byte
   * below the write position is a hole (zero) and everything after the copy
   * is zero-filled here.  Skipping the prefetch keeps appended writes local
   * even when the offset is not page aligned (e.g. after a short write). */
  bool beyond_eof = (page_offset(page) >= i_size_read(mapping->host) &&
                    !PageDirty(page)) ||
                    dtfs_ext_authoritative_hole(mapping->host, page->index);
  if (full_page) {
   /* Full-page overwrite: generic_perform_write copies all PAGE_SIZE bytes
    * immediately; dtfs_write_end zero-fills any rare short-copy tail before
    * marking Uptodate, saving one whole-page memset per page written. */
  } else if (beyond_eof) {
   /* No READ round trip; zero-fill so a short user copy still leaves the
    * sparse (zero) tail it would have read. */
   void *address = kmap_local_page(page);
   memset(address, 0, PAGE_SIZE);
   kunmap_local(address);
   flush_dcache_page(page);
   SetPageUptodate(page);
  } else {
   /* Partial in-file page: fetch the old content through the read cohort
    * with the page lock released, so no page lock spans the network. */
   struct inode *inode = mapping->host;
   struct dtfs_file *df = file->private_data;
   void *buffer = kmalloc(PAGE_SIZE, GFP_NOFS | __GFP_RETRY_MAYFAIL);
   if (!buffer) {
    ret = -ENOMEM;
   } else {
    unlock_page(page);
    for (;;) {
     ret = dtfs_read_buffer(DTFS_SB(inode->i_sb), inode->i_ino,
                            df ? df->fh : 0, page_offset(page),
                            atomic64_read(&DTFS_I(inode)->write_gen), buffer,
                            file && (file->f_flags & O_DIRECT));
     if (ret != -EAGAIN || direct)
      break;
     if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting)) {
      ret = -ESHUTDOWN;
      break;
     }
     if (signal_pending(current)) {
      ret = -ERESTARTSYS;
      break;
     }
     if (time_after_eq(jiffies, budget_deadline)) {
      ret = dtfs_read_plane_dead(sbi) ? -EIO : -EBUSY;
      break;
     }
     msleep_interruptible(20);
    }
    lock_page(page);
    if (!ret && !PageUptodate(page)) {
     void *address = kmap(page);
     memcpy(address, buffer, PAGE_SIZE);
     kunmap(page);
     flush_dcache_page(page);
     SetPageUptodate(page);
    }
    kfree(buffer);
   }
  }
 }
 if (ret) {
  unlock_page(page);
  put_page(page);
  return ret;
 }
 *pagep = page;
 return 0;
}
static int dtfs_write_end(struct file *file, struct address_space *mapping,
 loff_t pos, unsigned int len, unsigned int copied, struct page *page, void *fsdata)
{
 struct inode *inode = mapping->host;
 if (copied) {
  /* A content change invalidates every cached read block of this inode.
   * Bumping the per-inode generation is lock-free; rcache_serve compares
   * the generation captured when the fault was enqueued and treats a
   * mismatch as a miss, so the node-global rcache mutex is no longer in
   * the buffered-write hot path.  The page lock serializes this write
   * against an in-flight fault of the same page; writes to other pages
   * bump the same generation and only cost a spurious miss.  The Phase 4
   * disk tier still needs its explicit per-block invalidation (its file
   * delete is queued, never run under this page lock). */
  atomic64_inc(&DTFS_I(inode)->write_gen);
  dtfs_disk_invalidate_block(inode->i_ino, page_offset(page));
  if (!PageUptodate(page)) {
   if (unlikely(copied < PAGE_SIZE)) {
    unsigned int pgoff = offset_in_page(pos);
    void *address = kmap_local_page(page);

    if (pgoff)
     memset(address, 0, pgoff);
    if (pgoff + copied < PAGE_SIZE)
     memset((char *)address + pgoff + copied, 0,
            PAGE_SIZE - (pgoff + copied));
    kunmap_local(address);
   }
   flush_dcache_page(page);
   SetPageUptodate(page);
  } else {
   flush_dcache_page(page);
  }
  if (pos + copied > i_size_read(inode))
   i_size_write(inode, pos + copied);
  {
   struct dtfs_inode *wdi = DTFS_I(inode);
   struct timespec64 ts = current_time(inode);
   struct timespec64 cur_c = inode_get_ctime(inode);

   spin_lock(&wdi->mtime_lock);
   inode_set_mtime_to_ts(inode, ts);
   wdi->mtime_gen++;
   wdi->mtime_dirty = true;
   spin_unlock(&wdi->mtime_lock);
   if (!timespec64_equal(&cur_c, &ts))
    inode_set_ctime_to_ts(inode, ts);
  }
  if (!PageDirty(page))
   set_page_dirty(page);
  /* B01 sparse-hole: written bytes are data for SEEK_DATA/SEEK_HOLE (a
   * read-populated page is not).  ext4 allocates the block covering the
   * copied range, so page granularity matches its block granularity. */
  dtfs_ext_mark(inode, pos, copied);
 }
 unlock_page(page);
 put_page(page);
 return copied;
}
static vm_fault_t dtfs_page_mkwrite(struct vm_fault *vmf)
{
 struct address_space *mapping = vmf->vma->vm_file->f_mapping;
 struct dtfs_sb *sbi = DTFS_SB(mapping->host->i_sb);
 vm_fault_t result;
 int qret;

 if (sb_rdonly(mapping->host->i_sb))
  return VM_FAULT_SIGBUS;
 qret = dtfs_hard_dirty_admit(sbi, PAGE_SIZE);
 if (qret)
  return VM_FAULT_SIGBUS;
 qret = dtfs_quota_check_bytes(sbi, PAGE_SIZE);
 if (qret)
  return VM_FAULT_SIGBUS;
 qret = dtfs_qos_pace_io(sbi, true, PAGE_SIZE, jiffies + DTFS_TIMEOUT);
 if (qret)
  return VM_FAULT_SIGBUS;
 down_read(&mapping->invalidate_lock);
 result = filemap_page_mkwrite(vmf);
 /* A granted write fault allocates the page's block on ext4: it is data
  * for SEEK_DATA/SEEK_HOLE even before the application stores a byte. */
 if (result == VM_FAULT_LOCKED)
  dtfs_ext_mark(mapping->host, (loff_t)vmf->pgoff << PAGE_SHIFT,
                PAGE_SIZE);
 up_read(&mapping->invalidate_lock);
 return result;
}
static const struct vm_operations_struct dtfs_vm_ops = {
 .fault = filemap_fault,
 .map_pages = filemap_map_pages,
 .page_mkwrite = dtfs_page_mkwrite,
};
static int dtfs_mmap(struct file *file, struct vm_area_struct *vma)
{
 int ret;
 if ((vma->vm_flags & VM_SHARED) && (vma->vm_flags & VM_MAYWRITE)) {
  if (sb_rdonly(file_inode(file)->i_sb))
   return -EROFS;
  ret = dtfs_ensure_wb(file);
  if (ret)
   return ret;
 }
 ret = generic_file_mmap(file, vma);
 if (!ret)
  vma->vm_ops = &dtfs_vm_ops;
 return ret;
}
/* 6.8 的 address_space_operations 全面 folio 化：以下薄包装把 folio 回调
 * 转给既有的页级实现，行为不变。 */
static int dtfs_read_folio(struct file *file, struct folio *folio)
{
 return dtfs_readpage(file, &folio->page);
}
static bool dtfs_release_folio(struct folio *folio, gfp_t mask)
{
 return dtfs_releasepage(&folio->page, mask) != 0;
}
static void dtfs_invalidate_folio(struct folio *folio, size_t offset, size_t length)
{
 dtfs_invalidatepage(&folio->page, offset, length);
}
static void dtfs_free_folio(struct folio *folio)
{
 dtfs_freepage(&folio->page);
}
static const struct address_space_operations dtfs_aops = {
 /* 5.15 may_open() rejects open(O_DIRECT) with EINVAL unless ->direct_IO is
  * non-NULL (iomap-based filesystems use noop_direct_IO for exactly this
  * reason).  The iterator entry points clear IOCB_DIRECT before
  * generic_file_*, so this callback is never reached for application I/O;
  * keeping it satisfies the VFS gate while O_DIRECT is ignored (A1/C10). */
 .direct_IO = noop_direct_IO,
 .read_folio = dtfs_read_folio,
 .readahead=dtfs_readahead,
 .writepage = dtfs_writepage,
 .writepages = dtfs_writepages,
 .dirty_folio = dtfs_dirty_folio,
 .write_begin = dtfs_write_begin,
 .write_end = dtfs_write_end,
 .release_folio = dtfs_release_folio,
 .invalidate_folio = dtfs_invalidate_folio,
 .free_folio = dtfs_free_folio,
};

/* One xattr read through the journal-local view first, then the server.
 * The journal profile (exclusive claim + kernel DTF1 server granting
 * LOCAL_META/JOURNAL_V2) stores xattrs locally and applies them to the
 * server asynchronously, so a reader must serve the same view the writer
 * published.  dtfs_get_acl_inode() must use this too: posix_acl_create()
 * runs during open(O_CREAT) right after setfacl stored the parent's default
 * ACL, and a fetch straight from the server cannot see the pending journal
 * record (B01 acl.parity on the gate's journal profile, window 12). */
static ssize_t dtfs_xattr_read_view(struct inode *inode, const char *name,
                                    void *buffer, size_t size)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);

 if (dtfs_journal_ok(sbi) && name) {
  struct dtfs_local_xattr *lx;
  size_t lname = strlen(name);
  int lret = -ENODATA;

  /* The map node is freed by a concurrent set/remove once the lock is
   * dropped: answer entirely under dir_snap_lock (buffer is kernel
   * memory, the copy cannot fault). */
  mutex_lock(&di->dir_snap_lock);
  lx = dtfs_lx_find(di, name, lname);
  if (lx) {
   if (lx->removed)
    lret = -ENODATA;
   else if (buffer && size < lx->vlen)
    lret = -ERANGE;
   else {
    if (buffer && lx->vlen)
     memcpy(buffer, lx->data + lx->nlen, lx->vlen);
    lret = lx->vlen;
   }
  } else if (di->ino_local) {
   /* Locally created inode: the server knows no xattrs for it yet. */
   lret = -ENODATA;
  } else {
   lret = 1;   /* unknown here: fall through to the server */
  }
  mutex_unlock(&di->dir_snap_lock);
  if (lret != 1)
   return lret;
 }
 return dtfs_xattr_fetch(inode, DTFS_XATTR_GET, name, buffer, size);
}

static ssize_t dtfs_xattr_fetch(struct inode *inode, unsigned int opcode, const char *name,
 void *buffer, size_t size)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_slot *slot;
 unsigned long deadline = jiffies + DTFS_TIMEOUT;
 unsigned int attempt = 0, max_attempts = max_t(unsigned int, 4U, sbi->slots_count + 2U);
 size_t len, n = name ? strlen(name) : 0;
 int ret;

 ret = dtfs_meta_gate(inode);
 if (ret)
  return ret;
 if (n > XATTR_NAME_MAX)
  return -ERANGE;
 for (;;) {
  len = 0;
  slot = dtfs_begin_op(inode->i_sb, opcode, deadline);
  if (IS_ERR(slot)) {
   ret = PTR_ERR(slot);
   if ((dtfs_transport_retryable(ret) || ret == -EAGAIN) &&
       ++attempt < max_attempts && time_before(jiffies, deadline)) {
    atomic64_inc(&sbi->ev_reconnect_retries);
    continue;
   }
   return ret;
  }
  if (n)
   memcpy(slot->buffer, name, n);
  ret = dtfs_exchange(sbi, slot, opcode, inode->i_ino, 0, 0, 0, 0, n, &len);
  if (!ret) {
   if (len > XATTR_SIZE_MAX)
    ret = -E2BIG;
   else if (buffer && size < len)
    ret = -ERANGE;
   else {
    if (buffer && len)
     memcpy(buffer, slot->buffer, len);
    ret = len;
   }
   dtfs_slot_put(sbi, slot);
   return ret;
  }
  dtfs_slot_put(sbi, slot);
  if (dtfs_transport_retryable(ret) && ++attempt < max_attempts &&
      time_before(jiffies, deadline)) {
   atomic64_inc(&sbi->ev_reconnect_retries);
   continue;
  }
  return ret;
 }
}
static int dtfs_xattr_store_ver(struct inode *inode, const char *name,
 const void *value, size_t size, int flags, u64 exp_gen, bool keep_ctime)
{
 struct dtfs_slot *slot;
 size_t n = strlen(name), reply;
 int ret;
 /* A capability set or removal (including the VFS's ATTR_KILL_PRIV path)
  * invalidates the local "absent" answer. */
 if (name && !strcmp(name, XATTR_NAME_CAPS))
  WRITE_ONCE(DTFS_I(inode)->nocaps, false);
 /* Any xattr set/remove (ACL writes included: they arrive through
  * dtfs_set_acl -> here) invalidates the overlay negative-probe cache. */
 WRITE_ONCE(DTFS_I(inode)->ovl_absent, 0);
 if (sb_rdonly(inode->i_sb))
  return -EROFS;
 if (!n || n > XATTR_NAME_MAX || size > XATTR_SIZE_MAX)
  return -E2BIG;
 if (dtfs_journal_ok(DTFS_SB(inode->i_sb)) &&
     !dtfs_xattr_digest_server_direct(DTFS_SB(inode->i_sb), name)) {
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
  struct dtfs_inode *di = DTFS_I(inode);
  struct dtfs_local_xattr *lx;
  void *jbody;
  u32 jlen;
  u64 jseq;
  int jret;

  if (flags) {
   bool exists = false;

   mutex_lock(&di->dir_snap_lock);
   lx = dtfs_lx_find(di, name, n);
   if (lx)
    exists = !lx->removed;
   mutex_unlock(&di->dir_snap_lock);
   if (!lx && !di->ino_local)
    goto rpc_store;   /* existence unknown: the server decides */
   if (flags == XATTR_CREATE && exists)
    return -EEXIST;
   if (flags == XATTR_REPLACE && !exists)
    return -ENODATA;
  } else if (!value) {
   bool missing_local = false;

   mutex_lock(&di->dir_snap_lock);
   lx = dtfs_lx_find(di, name, n);
   if ((lx && lx->removed) || (!lx && di->ino_local))
    missing_local = true;
   mutex_unlock(&di->dir_snap_lock);
   if (missing_local)
    return -ENODATA;
  }
  jbody = kvmalloc(16 + n + size, GFP_NOFS | __GFP_NOWARN);
  if (!jbody)
   return -ENOMEM;
  put_unaligned_be64(inode->i_ino, jbody);
  put_unaligned_be32((u32)n, jbody + 8);
  if (value) {
   put_unaligned_be32((u32)size, jbody + 12);
   memcpy(jbody + 16, name, n);
   memcpy(jbody + 16 + n, value, size);
   jlen = 16 + n + size;
   jret = dtfs_journal_append(sbi, DTFS_J_XATTR_SET, jbody, jlen, &jseq);
  } else {
   memcpy(jbody + 12, name, n);
   jlen = 12 + n;
   jret = dtfs_journal_append(sbi, DTFS_J_XATTR_RM, jbody, jlen, &jseq);
  }
  kvfree(jbody);
  if (jret)
   return jret;
  mutex_lock(&di->dir_snap_lock);
  jret = dtfs_lx_store(di, name, n, value, (u32)size, value == NULL);
  mutex_unlock(&di->dir_snap_lock);
  if (!jret && !keep_ctime)
   inode_set_ctime_to_ts(inode, current_time(inode));
  return jret;
 }
rpc_store:
 ret = dtfs_meta_gate(inode);
 if (ret)
  return ret;
 slot = dtfs_begin(inode->i_sb);
 if (IS_ERR(slot))
  return PTR_ERR(slot);
 if (value) {
  u32 wire_flags = flags;
  u64 claim_gen = 0;

  /* D01-C5: the digest store on a version-checking server claims the
   * content generation the hash covered (header offset); the server
   * rejects the set with EAGAIN if a content change landed since.  The
   * journal path above never carries a claim (exclusive claims are the
   * single writer and the record applies asynchronously). */
  if (exp_gen) {
   if (dtfs_digest_ver_ok(DTFS_SB(inode->i_sb)) &&
       dtfs_xattr_digest_server_direct(DTFS_SB(inode->i_sb), name)) {
    wire_flags |= DTFS_XATTR_SET_FLAG_EXPECT_GEN;
    claim_gen = exp_gen;
   }
  }
  put_unaligned_be32(n, slot->buffer);
  memcpy(slot->buffer + 4, name, n);
  memcpy(slot->buffer + 4 + n, value, size);
  ret = dtfs_exchange(DTFS_SB(inode->i_sb), slot, DTFS_XATTR_SET, inode->i_ino, 0,
                       claim_gen, 0, wire_flags, 4 + n + size, &reply);
 } else {
  memcpy(slot->buffer, name, n);
  ret = dtfs_exchange(DTFS_SB(inode->i_sb), slot, DTFS_XATTR_REMOVE, inode->i_ino, 0,
                       0, 0, 0, n, &reply);
 }
 if (!ret && reply)
  ret = -EPROTO;
 dtfs_slot_put(DTFS_SB(inode->i_sb), slot);
 if (!ret && !keep_ctime)
  inode_set_ctime_to_ts(inode, current_time(inode));
 return ret;
}
/* Unversioned store (every caller except the digest producer). */
static int dtfs_xattr_store(struct inode *inode, const char *name,
 const void *value, size_t size, int flags)
{
 return dtfs_xattr_store_ver(inode, name, value, size, flags, 0, false);
}
/* trusted.overlay.* names overlayfs probes by name on every lookup and
 * copy-up step; a negative answer is stable on an exclusive-claim mount and
 * is remembered per inode (bit index below). */
static const char *const dtfs_ovl_xattr_names[] = {
 "trusted.overlay.origin",
 "trusted.overlay.metacopy",
 "trusted.overlay.redirect",
 "trusted.overlay.impure",
 "trusted.overlay.opaque",
 "trusted.overlay.nlink",
 "trusted.overlay.upper",
 "trusted.overlay.protattr",
};
static int dtfs_ovl_xattr_slot(const char *name)
{
 unsigned int i;
 if (!name)
  return -1;
 for (i = 0; i < ARRAY_SIZE(dtfs_ovl_xattr_names); i++)
  if (!strcmp(name, dtfs_ovl_xattr_names[i]))
   return i;
 return -1;
}
/* G11 W8 (B01 xattr errno table): only the four standard namespaces may
 * reach the store.  The catch-all handler's empty prefix used to accept
 * any name (setxattr("foo.bar") returned ok); ext4 answers ENOTSUP. */
/* ================= Feature 1: async SHA256 digest xattr =================
 * Bazel's --unix_digest_hash_attribute_name trusts the attribute's RAW
 * bytes as the file digest (32 raw bytes for SHA256, no validation).  The
 * producer below runs only when an inode is fully settled (no dirty or
 * writeback pages, no staged entries, no open writers), under the byte
 * cap, and reads the contents through the normal client read path -- so
 * it adds no new consistency surface.  The server side owns the
 * authoritative invalidation on every content change.
 *
 * Claim mode decides what may be TRUSTED client-side (D01 window 8):
 *  - Exclusive claim (single writer): the local (ino,gen,size,mtime) cache
 *    is authoritative between local content changes; the hash may reuse
 *    the page cache.  A cache miss reads the server value once (fresh
 *    mounts serve a previous mount's attribute without rehashing), and
 *    only for an inode this mount has never written (write_gen still at
 *    its instantiation base): a journal-replayed stale set must never be
 *    served.
 *  - Shared claim (multi-writer): the local cache and the journal-local
 *    xattr overlay are never consulted -- another client's write is
 *    invisible to both.  Every query reads the server's copy (the srv
 *    side drops it before any content-changing ack, foreign writes
 *    included), and the lazy hash is fed from the SERVER, never from
 *    local pages that a foreign write may have made stale.  The store is
 *    forced server-direct so the drop contract stays the sole authority.
 * Over-cap or failed files get no attribute at all: Bazel then hashes the
 * file itself. */
static bool dtfs_digest_settled(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

 if (!S_ISREG(inode->i_mode) || !inode->i_nlink)
  return false;
 /* Exclusive mounts require an active claim epoch for local cache authority.
  * Shared mounts against servers that only implement exclusive claims
  * (claim_unsupported=true) still have authoritative server-side xattr +
  * generation validation and may query/compute user.sha256 once local writes
  * are settled. */
 if (sbi->claim_done && !sbi->claim_unsupported) {
  if (READ_ONCE(di->epoch) != READ_ONCE(sbi->claim_epoch))
   return false;
 } else if (dtfs_is_single_writer(sbi)) {
  return false;
 }
 if (atomic_read(&di->open_writers) > 0)
  return false;
 if (!xa_empty(&di->stage_pages))
  return false;
 if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) ||
     mapping_tagged(inode->i_mapping, PAGECACHE_TAG_WRITEBACK))
  return false;
 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return false;
 return true;
}
static void dtfs_digest_local_drop(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);

 if (READ_ONCE(di->digest_valid)) {
  WRITE_ONCE(di->digest_valid, false);
  atomic64_inc(&DTFS_SB(inode->i_sb)->ev_digest_drops);
 }
}
/* D01-C5: true when the server implements the digest content-version
 * handshake (GETATTR generation + preconditioned digest SETXATTR).  An old
 * server never grants the bit; the producer then keeps the unversioned
 * store (no server-side digest-drop contract exists there anyway). */
static bool dtfs_digest_ver_ok(struct dtfs_sb *sbi)
{
 return sbi->caps_done && (sbi->caps_granted & DTFS_CAP_DIGEST_VER);
}

/* Refresh the inode's server view and, when the server grants
 * DTFS_CAP_DIGEST_VER, capture the content generation that view is at --
 * the version the digest hash and its preconditioned store must claim. */
static int dtfs_digest_srv_snapshot(struct inode *inode, u64 *sgen)
{
 u8 response[sizeof(struct dtfs_stat) + sizeof(__be64)];
 struct dtfs_stat *stat = (struct dtfs_stat *)response;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 size_t len;
 int ret;

 *sgen = 0;
 if (!dtfs_digest_ver_ok(sbi))
  return dtfs_refresh(inode);
 ret = dtfs_rpc(inode->i_sb, DTFS_GETATTR, inode->i_ino, 0, 0, 0,
                DTFS_GETATTR_FLAG_GEN, NULL, 0, response, sizeof(response),
                &len);
 if (ret)
  return ret;
 if (len != sizeof(response) || be64_to_cpu(stat->ino) != inode->i_ino)
  return -EPROTO;
 {
  u64 remote_gen = get_unaligned_be64(response + sizeof(*stat));

  ret = dtfs_apply_stat_ext(inode, stat, remote_gen, true, false, NULL);
  if (!ret)
   *sgen = remote_gen;
 }
 return ret;
}

/* Best-effort server copy of a computed digest.  The digest_wait_ms bound
 * owns the whole lazy getxattr, but the journal append's backpressure wait
 * is unbounded (it sleeps until the worker drains below the watermark,
 * which an unreachable server never does) -- so skip the store when the
 * caller's bound has already passed or the journal sits above its
 * watermark.  The value this mount serves comes from its local cache; a
 * skipped store only costs a later remount a recompute.
 *
 * @exp_gen is the server content generation the hash covered (0 = no
 * claim): with DTFS_CAP_DIGEST_VER the SETXATTR carries it and the server
 * rejects the store (EAGAIN, fail-closed) if any content change landed
 * between the hash and the set -- the D01-C5 stale-digest race. */
/* v0.3 FUSE v2 parity: user.sha256 defaults to 64-byte lowercase ASCII hex
 * (dtfs_sha256_to_hex); sha256_fmt=raw restores legacy 32-byte binary output. */
static int dtfs_digest_copy_out(const struct dtfs_sb *sbi,
                                const u8 raw[SHA256_DIGEST_SIZE],
                                void *buffer, size_t size)
{
 if (sbi->sha256_raw) {
  if (!buffer || !size)
   return DTFS_SHA256_RAW_BYTES;
  if (size < DTFS_SHA256_RAW_BYTES)
   return -ERANGE;
  memcpy(buffer, raw, DTFS_SHA256_RAW_BYTES);
  return DTFS_SHA256_RAW_BYTES;
 }
 if (!buffer || !size)
  return DTFS_SHA256_HEX_BYTES;
 if (size < DTFS_SHA256_HEX_BYTES)
  return -ERANGE;
 dtfs_sha256_to_hex(raw, (char *)buffer);
 return DTFS_SHA256_HEX_BYTES;
}

static void dtfs_digest_store(struct dtfs_sb *sbi, struct inode *inode,
                              const u8 digest[SHA256_DIGEST_SIZE],
                              unsigned long deadline, u64 exp_gen)
{
 uint delay = READ_ONCE(dtfs_digest_store_delay_ms);
 char hex[DTFS_SHA256_HEX_BYTES];
 const void *val = digest;
 size_t vlen = DTFS_SHA256_RAW_BYTES;
 int ret;

 if (deadline && time_after_eq(jiffies, deadline))
  return;
 if (dtfs_journal_ok(sbi) &&
     atomic64_read(&sbi->journal_bytes) > dtfs_journal_watermark())
  return;
 if (!exp_gen && dtfs_digest_ver_ok(sbi) && !dtfs_is_single_writer(sbi))
  return;
 if (delay)
  msleep(delay);
 if (!sbi->sha256_raw) {
  dtfs_sha256_to_hex(digest, hex);
  val = hex;
  vlen = DTFS_SHA256_HEX_BYTES;
 }
 ret = dtfs_xattr_store_ver(inode, READ_ONCE(dtfs_digest_name), val,
                            vlen, 0, exp_gen, true);
 if (!exp_gen)
  return;
 if (ret == -EAGAIN)
  atomic64_inc(&sbi->ev_digest_ver_rejects);
 else if (!ret)
  atomic64_inc(&sbi->ev_digest_ver_sets);
}
static int dtfs_digest_get_cached(struct inode *inode, void *buffer, size_t size)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct timespec64 mtime;
 int ret = 0;

 mutex_lock(&di->wb_lock);
 mtime = inode_get_mtime(inode);
 if (di->digest_valid &&
     READ_ONCE(di->epoch) == READ_ONCE(sbi->claim_epoch) &&
     di->digest_gen == atomic64_read(&di->write_gen) &&
     di->digest_size == i_size_read(inode) &&
     timespec64_equal(&di->digest_mtime, &mtime)) {
  ret = dtfs_digest_copy_out(sbi, di->digest, buffer, size);
 }
 mutex_unlock(&di->wb_lock);
 return ret;
}
static void dtfs_digest_work(struct work_struct *work);
static void dtfs_digest_schedule(struct inode *inode)
{
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

 if (!READ_ONCE(dtfs_digest_enabled) || !dtfs_digest_wq)
  return;
 /* Lazy PRD revision: no background hashing unless eager mode is opted
  * in -- the default path computes only inside a getxattr query. */
 if (!READ_ONCE(dtfs_digest_eager))
  return;
 if (!S_ISREG(inode->i_mode) || READ_ONCE(sbi->stopping) ||
     READ_ONCE(sbi->umounting))
  return;
 mutex_lock(&di->wb_lock);
 if (di->digest_scheduled || !igrab(inode)) {
  mutex_unlock(&di->wb_lock);
  return;
 }
 di->digest_scheduled = true;
 mutex_unlock(&di->wb_lock);
 /* Debounce: a burst of settling writes coalesces into one check. */
 if (!queue_delayed_work(dtfs_digest_wq, &di->digest_work,
                         msecs_to_jiffies(DTFS_DIGEST_DELAY_MS))) {
  mutex_lock(&di->wb_lock);
  di->digest_scheduled = false;
  mutex_unlock(&di->wb_lock);
  iput(inode);
 }
}
#define DTFS_DIGEST_BATCH_PAGES 16U

/* Feed one settled file into the SHA256 context.  On an exclusive claim the
 * page cache is authoritative (single writer) and saves the network; on a
 * shared claim the cache carries no foreign-write invalidation, so EVERY
 * page is fetched through the normal cohort read path (with the inode's
 * repairable read handle) -- hashing a stale page would re-store the OLD
 * digest over the server's content-change drop. */
static int dtfs_digest_feed(struct inode *inode, struct shash_desc *desc,
                            u64 wgen, u64 fh, bool cache_ok, void *scratch,
                            unsigned long deadline)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 loff_t size = i_size_read(inode);
 pgoff_t idx = 0, pages = (size + PAGE_SIZE - 1) >> PAGE_SHIFT;

 while (idx < pages) {
  u32 part = min_t(u64, PAGE_SIZE, (u64)size - ((u64)idx << PAGE_SHIFT));
  struct page *page;
  int ret;

  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
   return -ESHUTDOWN;
  if (deadline && time_after_eq(jiffies, deadline))
   return -EAGAIN;
  if (cache_ok) {
   page = find_get_page(inode->i_mapping, idx);
   if (page) {
    if (PageUptodate(page)) {
     void *addr = kmap_local_page(page);

     crypto_shash_update(desc, addr, part);
     kunmap_local(addr);
     put_page(page);
     idx++;
     continue;
    }
    put_page(page);
   }
  }
  if (!fh)
   fh = dtfs_read_fh_get(inode);
  /* When handle-less (page 0 on a cold inode), issue one single-page cohort
   * read so the worker's by-ino repair opens & installs di->read_fh once;
   * subsequent pages then coalesce into DTFS_READ_BATCH frames with fh!=0. */
  if ((!fh && !dtfs_stateless_data(sbi)) || cache_ok || pages - idx == 1) {
   ret = dtfs_read_buffer_until(sbi, inode->i_ino, fh, (u64)idx << PAGE_SHIFT,
                                wgen, scratch, false, deadline);
   if (ret)
    return ret;
   crypto_shash_update(desc, scratch, part);
   if (!fh)
    fh = dtfs_read_fh_get(inode);
   idx++;
   continue;
  }
  {
   struct dtfs_read_req *reqs[DTFS_DIGEST_BATCH_PAGES];
   unsigned int n = min_t(pgoff_t, DTFS_DIGEST_BATCH_PAGES, pages - idx);
   unsigned int i, queued = 0, widx;

   for (i = 0; i < n; i++) {
    struct dtfs_read_req *req;

    req = kvmalloc(sizeof(*req) + PAGE_SIZE, GFP_NOFS | __GFP_NOWARN);
    if (!req)
     break;
    memset(req, 0, sizeof(*req));
    req->sbi = sbi;
    req->buffer = req + 1;
    req->ino = inode->i_ino;
    req->fh = fh;
    req->offset = (u64)(idx + i) << PAGE_SHIFT;
    req->size = PAGE_SIZE;
    req->no_disk = false;
    req->queued_ns = ktime_get_ns();
    req->epoch = READ_ONCE(sbi->claim_epoch);
    req->wgen = wgen;
    req->deadline = deadline;
    refcount_set(&req->refs, 1);
    init_completion(&req->done);
    dtfs_fh_track_inc(sbi, req->fh);
    reqs[queued++] = req;
   }
   if (!queued)
    return -ENOMEM;
   atomic64_add(queued, &sbi->ev_read_buffer);
   spin_lock(&sbi->read_lock);
   if (!sbi->read_workers_initialized || READ_ONCE(sbi->stopping)) {
    spin_unlock(&sbi->read_lock);
    for (i = 0; i < queued; i++) {
     dtfs_fh_track_dec(sbi, reqs[i]->fh);
     dtfs_read_req_put(reqs[i]);
    }
    return -ESHUTDOWN;
   }
   for (i = 0; i < queued; i++) {
    refcount_inc(&reqs[i]->refs);
    list_add_tail(&reqs[i]->node, &sbi->read_queue);
   }
   atomic_add(queued, &sbi->read_inflight);
   spin_unlock(&sbi->read_lock);
   widx = (unsigned int)atomic_inc_return(&sbi->read_cursor) %
          dtfs_read_worker_count();
   queue_work(system_unbound_wq, &sbi->read_workers[widx].work);

   ret = 0;
   for (i = 0; i < queued; i++) {
    int wret;

    if (ret) {
     WRITE_ONCE(reqs[i]->abandoned, true);
     /* Publish abandoned flag before dropping caller's req reference. */
     smp_mb();
     atomic64_inc(&sbi->ev_read_abandoned);
     dtfs_read_req_put(reqs[i]);
     continue;
    }
    wret = dtfs_read_wait(sbi, reqs[i]);
    if (wret) {
     WRITE_ONCE(reqs[i]->abandoned, true);
     /* Publish abandoned flag before dropping caller's req reference. */
     smp_mb();
     atomic64_inc(&sbi->ev_read_abandoned);
     ret = (wret == -ETIMEDOUT) ?
           (dtfs_read_plane_dead(sbi) ? -EIO : -EBUSY) : wret;
    } else {
     ret = dtfs_read_result_errno(sbi, reqs[i]->result);
     if (!ret) {
      u32 bpart = min_t(u64, PAGE_SIZE,
                        (u64)size - ((u64)(idx + i) << PAGE_SHIFT));
      crypto_shash_update(desc, reqs[i]->buffer, bpart);
     }
    }
    dtfs_read_req_put(reqs[i]);
   }
   if (ret)
    return ret;
   idx += queued;
  }
 }
 return 0;
}
/* Hash @inode's current contents (captured @gen) into @digest.  @deadline
 * (jiffies, 0 = unbounded) bounds the lazy getxattr wait; a bound hit
 * returns -EAGAIN and the caller answers ENODATA so Bazel falls back. */
static int dtfs_digest_compute(struct inode *inode, u64 gen,
                               unsigned long deadline, u8 digest[32])
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct crypto_shash *tfm;
 struct shash_desc *desc;
 void *scratch;
 u64 fh = 0;
 int ferr = 0;
 int ret = -ENOMEM;

 tfm = crypto_alloc_shash("sha256", 0, 0);
 if (IS_ERR_OR_NULL(tfm))
  return -ENOENT;
 desc = kzalloc(sizeof(*desc) + crypto_shash_descsize(tfm),
                GFP_NOFS | __GFP_NOWARN);
 scratch = kmalloc(PAGE_SIZE, GFP_NOFS | __GFP_NOWARN);
 if (desc && scratch) {
  /* A cohort READ with fh=0 reaches the server as EBADF: resolve the
   * inode's repairable read handle (the same source as the fault and
   * readahead paths) so any page-cache miss can fetch through the normal
   * read path.
   *
   * With a caller deadline (the lazy getxattr) a handle-less inode stays
   * handle-less: dtfs_read_fh_open() waits out the full RPC timeout for
   * its OPEN, which alone exceeds digest_wait_ms (review fix: the bound
   * covers the WHOLE wait).  fh=0 requests are served by the read
   * worker's by-ino path, which opens AND installs the handle there, so
   * the caller's wait is bounded by the read-wait deadline and later
   * queries reuse the installed handle. */
  fh = dtfs_read_fh_get(inode);
  if (!fh && !deadline)
   fh = dtfs_read_fh_open(inode, &ferr, true);
  if (fh || deadline) {
   desc->tfm = tfm;
   ret = crypto_shash_init(desc);
   if (!ret)
    ret = dtfs_digest_feed(inode, desc, gen, fh,
                           dtfs_is_single_writer(sbi),
                           scratch, deadline);
   if (!ret)
    ret = crypto_shash_final(desc, digest);
  } else {
   ret = ferr ? ferr : -EBADF;
  }
 }
 kfree(scratch);
 kfree(desc);
 crypto_free_shash(tfm);
 return ret;
}
static void dtfs_digest_work(struct work_struct *work)
{
 struct dtfs_inode *di =
  container_of(to_delayed_work(work), struct dtfs_inode, digest_work);
 struct inode *inode = &di->vfs;
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct timespec64 mtime;
 u8 digest[SHA256_DIGEST_SIZE];
 u64 gen, size;
 unsigned long now;

 /* Eager mode only (lazy PRD revision): the default path never hashes in
  * the background. */
 if (READ_ONCE(dtfs_digest_enabled) && READ_ONCE(dtfs_digest_eager) &&
     !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting) &&
     dtfs_digest_settled(inode)) {
  size = (u64)i_size_read(inode);
  now = jiffies;
  if (size > READ_ONCE(dtfs_digest_max_bytes)) {
   /* Over cap: no compute, no attribute; the verdict is cached briefly. */
   if (!(READ_ONCE(di->digest_oversize_size) == size &&
         time_before(now, READ_ONCE(di->digest_oversize_until)))) {
    WRITE_ONCE(di->digest_oversize_size, size);
    WRITE_ONCE(di->digest_oversize_until, now + msecs_to_jiffies(5000));
    atomic64_inc(&sbi->ev_digest_oversize);
   }
  } else {
   gen = atomic64_read(&di->write_gen);
   if (!(di->digest_valid && di->digest_gen == gen &&
         di->digest_size == size) &&
       !dtfs_digest_compute(inode, gen, 0, digest)) {
    /* Re-validate AFTER the read: a write raced the hash if gen, size or
     * mtime moved, or the inode is no longer settled.  The value is only
     * ever stored for the exact bytes just hashed. */
    mtime = inode_get_mtime(inode);
    if (gen == atomic64_read(&di->write_gen) &&
        size == (u64)i_size_read(inode) && dtfs_digest_settled(inode)) {
     /* No claimed server generation here: on a version-checking server
      * the shared-claim store below is skipped fail-closed (the local
      * cache stays this mount's only value; the lazy path stores). */
     dtfs_digest_store(sbi, inode, digest, 0, 0);
     mutex_lock(&di->wb_lock);
     memcpy(di->digest, digest, sizeof(digest));
     di->digest_gen = gen;
     di->digest_size = size;
     di->digest_mtime = mtime;
     WRITE_ONCE(di->digest_valid, true);
     mutex_unlock(&di->wb_lock);
     atomic64_inc(&sbi->ev_digest_eager_sets);
    }
   }
  }
 }
 mutex_lock(&di->wb_lock);
 di->digest_scheduled = false;
 mutex_unlock(&di->wb_lock);
 iput(inode);
}
static bool dtfs_xattr_ns_ok(const char *name)
{
 if (!name)
  return false;
 return !strncmp(name, XATTR_USER_PREFIX, XATTR_USER_PREFIX_LEN) ||
        !strncmp(name, XATTR_TRUSTED_PREFIX, XATTR_TRUSTED_PREFIX_LEN) ||
        !strncmp(name, XATTR_SECURITY_PREFIX, XATTR_SECURITY_PREFIX_LEN) ||
        !strncmp(name, XATTR_SYSTEM_PREFIX, XATTR_SYSTEM_PREFIX_LEN);
}

/* The digest attribute's value and invalidation are SERVER state: the srv
 * side drops it before any content-changing ack (foreign clients included).
 * A shared claim must therefore read it straight from the server -- never
 * from the local (gen,size,mtime) cache and never through the journal-local
 * xattr overlay, both of which would mask another client's drop. */
static ssize_t dtfs_digest_server_read(struct inode *inode, const char *name,
                                       void *buffer, size_t size)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 u8 tmp[DTFS_SHA256_HEX_BYTES];
 u8 raw[DTFS_SHA256_RAW_BYTES];
 ssize_t got;

 /* A client-only inode (journal-created, not yet applied) has no server
  * value to read. */
 if (DTFS_I(inode)->ino_local)
  return -ENODATA;
 got = dtfs_xattr_fetch(inode, DTFS_XATTR_GET, name, tmp, sizeof(tmp));
 if (got < 0)
  return got;
 if (got == DTFS_SHA256_RAW_BYTES)
  return dtfs_digest_copy_out(sbi, tmp, buffer, size);
 if (got == DTFS_SHA256_HEX_BYTES &&
     dtfs_sha256_from_hex((const char *)tmp, raw) == 0)
  return dtfs_digest_copy_out(sbi, raw, buffer, size);
 /* Pass through custom non-standard user values verbatim. */
 if (!buffer || !size)
  return got;
 if (size < (size_t)got)
  return -ERANGE;
 memcpy(buffer, tmp, got);
 return got;
}

/* Digest-name mutations must reach the server directly when the mount
 * journals: on a shared claim a journaled (async) copy would be invisible
 * to the server-side drop contract, and on replay could resurrect a value
 * the server already dropped.  Exclusive claims keep the journal path
 * unchanged (the local cache is authoritative there). */
static bool dtfs_xattr_digest_server_direct(struct dtfs_sb *sbi,
                                            const char *name)
{
 if (!READ_ONCE(dtfs_digest_enabled) || dtfs_is_single_writer(sbi))
  return false;
 return name && !strcmp(name, READ_ONCE(dtfs_digest_name));
}

static int dtfs_xattr_get(const struct xattr_handler *handler, struct dentry *dentry,
 struct inode *inode, const char *name, void *buffer, size_t size)
{
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_inode *di = DTFS_I(inode);
 bool exclusive = dtfs_is_single_writer(sbi);
 int slot;
 int ret;
 if (!dtfs_xattr_ns_ok(name))
  return -EOPNOTSUPP;
 /* Feature 1: the digest xattr.  An exclusive claim (single writer) serves
  * the local (gen,size,mtime) cache; a shared claim NEVER trusts it
  * (D01 window 8: the primary mount is shared so a second client can
  * attach, and only the server sees that client's writes). */
 if (READ_ONCE(dtfs_digest_enabled) && name &&
     !strcmp(name, READ_ONCE(dtfs_digest_name))) {
  atomic64_inc(&sbi->ev_digest_gets);
  if (exclusive) {
   int dret = dtfs_digest_get_cached(inode, buffer, size);

   if (dret)
    return dret;
  }
  /* Lazy PRD revision: only a CLEAN inode is a candidate; while writes
   * are dirty/in flight the server-side value would be stale for this
   * mount's own writes (the server's authoritative invalidation is the
   * cross-client guarantee). */
  if (!dtfs_digest_settled(inode))
   return -ENODATA;
  {
   struct dtfs_inode *ddi = DTFS_I(inode);
   u64 ngen = atomic64_read(&ddi->write_gen);
   bool never_written = ngen == READ_ONCE(ddi->write_gen_base);
   u64 dsize, sgen = 0;
   struct timespec64 smtime;
   unsigned long now;

   if (!exclusive) {
    /* Shared claim: our inode view carries no foreign-write signal, so
     * refresh size/mtime (and, when the server grants DTFS_CAP_DIGEST_VER,
     * the content generation) from the server -- the hash must cover the
     * server's CURRENT extent, and the post-compute check below needs a
     * baseline to validate against. */
    if (dtfs_digest_srv_snapshot(inode, &sgen))
     return -ENODATA;
   }
   dsize = (u64)i_size_read(inode);
   smtime = inode_get_mtime(inode);
   now = jiffies;
   if (dsize > READ_ONCE(dtfs_digest_max_bytes)) {
    /* GEN SHA256 UPPER SIZE: over-cap files never compute; the verdict
     * is cached per (ino, size) briefly so probes do not retry. */
    if (!(READ_ONCE(ddi->digest_oversize_size) == dsize &&
          time_before(now, READ_ONCE(ddi->digest_oversize_until)))) {
     WRITE_ONCE(ddi->digest_oversize_size, dsize);
     WRITE_ONCE(ddi->digest_oversize_until,
                now + msecs_to_jiffies(5000));
     atomic64_inc(&sbi->ev_digest_oversize);
    }
    return -ENODATA;
   }
   /* Server-authoritative value.  Shared: the sole judge (a present value
    * was produced for this exact content; any later content change -- ours
    * or another client's -- dropped it before its ack).  Exclusive: served
    * only for an inode this mount has never written (write_gen still at
    * its instantiation base), so a fresh mount returns a previous mount's
    * attribute without hashing (D01-C2 remount contract) while a
    * journal-replayed stale set can never be served after a local write. */
   if (!exclusive || never_written) {
    ssize_t sret = dtfs_digest_server_read(inode, name, buffer, size);

    if (!exclusive) {
     atomic64_inc(&sbi->ev_digest_srv_reads);
     if (sret == -ENODATA) {
      /* A settled shared inode whose digest is GONE had its content
       * changed by another client: the srv side drops the attribute
       * before the write ack, and nothing else signals the change to
       * this mount.  Our clean pages may predate it, so drop them -- the
       * recompute below reads from the server regardless, and every
       * later ordinary read refills fresh (D01-C2/C5 read the expected
       * content back through this same mount). */
      invalidate_mapping_pages(inode->i_mapping, 0, -1);
     }
    }
    if (sret >= 0)
     return sret;
    if (sret == -ERANGE)
     return sret;
    /* ENODATA / EOPNOTSUPP / failed fetch: no usable server value -- fall
     * through to the lazy producer, which fails open to ENODATA. */
   }
   {
    u8 ndigest[SHA256_DIGEST_SIZE];
    struct timespec64 nmtime;
    unsigned long ddeadline = jiffies + msecs_to_jiffies(clamp_t(uint,
        READ_ONCE(dtfs_digest_wait_ms), 1U, 60000U));
    unsigned long store_deadline;
    int lret = -ENODATA;

    while (!mutex_trylock(&ddi->digest_lock)) {
     if (signal_pending(current) || READ_ONCE(sbi->stopping) ||
         READ_ONCE(sbi->umounting))
      return -ENODATA;
     if (time_after_eq(jiffies, ddeadline))
      return -ENODATA;
     usleep_range(500, 1000);
    }
    /* Re-check inside digest_lock so concurrent callers on the same inode
     * share the first producer's result with zero duplicate page reads. */
    if (exclusive) {
     int dret = dtfs_digest_get_cached(inode, buffer, size);

     if (dret) {
      mutex_unlock(&ddi->digest_lock);
      return dret;
     }
    }
    if (!exclusive || never_written) {
     ssize_t sret = dtfs_digest_server_read(inode, name, buffer, size);

     if (!exclusive)
      atomic64_inc(&sbi->ev_digest_srv_reads);
     if (sret >= 0 || sret == -ERANGE) {
      mutex_unlock(&ddi->digest_lock);
      return (int)sret;
     }
    }
    /* One bounded computation per (ino, gen, size): the first getxattr
     * pays for it; every later exclusive query hits the local cache.  On
     * shared claims the hash is fed from the SERVER (see
     * dtfs_digest_compute): stale local pages are never hashed. */
    if (dtfs_digest_compute(inode, ngen, ddeadline, ndigest))
     goto out_digest_unlock; /* bound hit or read failure: Bazel falls back */
    if (!exclusive) {
     /* Re-validate against the server after the read: a foreign write
      * that landed while we hashed moved size, mtime or the content
      * generation, and the value we computed is for pre-write bytes.
      * With DTFS_CAP_DIGEST_VER the generation captured here is the
      * claimed version the preconditioned SETXATTR below must match --
      * the server rejects that store (EAGAIN) if any content change
      * lands between this check and the set, so a stale digest is never
      * published (D01-C5). */
     struct timespec64 cmtime;
     u64 cgen = 0;

     if (dtfs_digest_srv_snapshot(inode, &cgen))
      goto out_digest_unlock;
     cmtime = inode_get_mtime(inode);
     if (dsize != (u64)i_size_read(inode) ||
         !timespec64_equal(&smtime, &cmtime) ||
         (dtfs_digest_ver_ok(sbi) && cgen != sgen))
      goto out_digest_unlock;
     sgen = cgen;
    }
    nmtime = inode_get_mtime(inode);
    if (ngen != atomic64_read(&ddi->write_gen) ||
        dsize != (u64)i_size_read(inode) || !dtfs_digest_settled(inode))
     goto out_digest_unlock; /* raced a write: never serve a stale value */
    store_deadline = max_t(unsigned long, ddeadline,
                           jiffies + msecs_to_jiffies(500));
    dtfs_digest_store(sbi, inode, ndigest, store_deadline, sgen);
    if (exclusive) {
     mutex_lock(&ddi->wb_lock);
     memcpy(ddi->digest, ndigest, sizeof(ndigest));
     ddi->digest_gen = ngen;
     ddi->digest_size = dsize;
     ddi->digest_mtime = nmtime;
     WRITE_ONCE(ddi->digest_valid, true);
     mutex_unlock(&ddi->wb_lock);
    }
    atomic64_inc(&sbi->ev_digest_lazy_sets);
    lret = dtfs_digest_copy_out(sbi, ndigest, buffer, size);
out_digest_unlock:
    mutex_unlock(&ddi->digest_lock);
    return lret;
   }
  }
 }
 /* 5.15's __generic_file_write_iter() calls file_remove_privs() before every
  * buffered write, which probes security.capability; overlayfs probes the
  * trusted.overlay.* names on every lookup/copy-up.  The authoritative
  * negative answers below stay valid until an xattr set/remove through this
  * mount (which clears them), so check them before taking the inode lock and
  * walking the local-xattr map -- neither may sit in the write(2) path. */
 if (exclusive && name && !strcmp(name, XATTR_NAME_CAPS) &&
     READ_ONCE(di->nocaps)) {
  this_cpu_inc(sbi->hot->caps_cached);
  return -ENODATA;
 }
 /* Same argument for the overlayfs negative probes (A23): overlayfs reads
  * origin/metacopy/redirect/impure/opaque... on every lookup and copy-up,
  * and each miss used to be a full RTT. */
 slot = dtfs_ovl_xattr_slot(name);
 if (exclusive && slot >= 0 && (READ_ONCE(di->ovl_absent) & BIT(slot))) {
  atomic64_inc(&sbi->ev_ovl_xattr_cached);
  return -ENODATA;
 }
 ret = dtfs_xattr_read_view(inode, name, buffer, size);
 if ((ret == -ENODATA || ret == -EOPNOTSUPP) && name &&
     !strcmp(name, XATTR_NAME_CAPS))
  WRITE_ONCE(di->nocaps, true);
 if ((ret == -ENODATA || ret == -EOPNOTSUPP) && exclusive && slot >= 0)
  WRITE_ONCE(di->ovl_absent, READ_ONCE(di->ovl_absent) | BIT(slot));
 return ret;
}
static int dtfs_xattr_set(const struct xattr_handler *handler, struct mnt_idmap *idmap,
 struct dentry *dentry, struct inode *inode, const char *name, const void *value,
 size_t size, int flags)
{
 int ret;
 if (!dtfs_xattr_ns_ok(name))
  return -EOPNOTSUPP;
 ret = dtfs_acl_check_dentry(DTFS_SB(inode->i_sb), dentry, DTFS_ACL_PERM_WRITE);
 if (ret)
  return ret;
 /* A userspace set or remove of the digest attribute owns its value: the
  * local (gen,size,mtime) cache would otherwise shadow a successful
  * removexattr (getxattr keeps answering the cached 32 bytes while
  * listxattr already omits the name) and silently ignore a setxattr.  Dropped
  * before the store so a failing store stays fail-closed too; the next query
  * re-derives (recompute on this mount, or the stored server value). */
 if (READ_ONCE(dtfs_digest_enabled) && name &&
     !strcmp(name, READ_ONCE(dtfs_digest_name)))
  dtfs_digest_local_drop(inode);
 return dtfs_xattr_store(inode, name, value, size, flags);
}
static ssize_t dtfs_listxattr(struct dentry *dentry, char *buffer, size_t size)
{
 struct inode *inode = d_inode(dentry);
 struct dtfs_inode *di = DTFS_I(inode);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);
 struct dtfs_local_xattr *lx;
 ssize_t base = 0;
 u8 *tmp = NULL;
 size_t need = 0, at, namelen;

 if (!dtfs_journal_ok(sbi))
  return dtfs_xattr_fetch(inode, DTFS_XATTR_LIST, NULL, buffer, size);
 if (!di->ino_local) {
  tmp = kvmalloc(XATTR_SIZE_MAX, GFP_NOFS | __GFP_NOWARN);
  if (!tmp)
   return -ENOMEM;
  base = dtfs_xattr_fetch(inode, DTFS_XATTR_LIST, NULL, tmp, XATTR_SIZE_MAX);
  if (base == -ENODATA || base == -EOPNOTSUPP)
   base = 0;
  else if (base < 0) {
   kvfree(tmp);
   return base;
  }
 }
 mutex_lock(&di->dir_snap_lock);
 for (at = 0; at < (size_t)base; at += namelen + 1) {
  namelen = strlen((const char *)tmp + at);
  if (at + namelen + 1 > (size_t)base)
   break;
  if (dtfs_lx_find(di, (const char *)tmp + at, namelen))
   continue;
  need += namelen + 1;
 }
 list_for_each_entry(lx, &di->local_xattrs, node) {
  if (!lx->removed)
   need += lx->nlen + 1;
 }
 if (!buffer || !size) {
  mutex_unlock(&di->dir_snap_lock);
  kvfree(tmp);
  return need;
 }
 if (size < need) {
  mutex_unlock(&di->dir_snap_lock);
  kvfree(tmp);
  return -ERANGE;
 }
 {
  size_t w = 0;

  for (at = 0; at < (size_t)base; at += namelen + 1) {
   namelen = strlen((const char *)tmp + at);
   if (at + namelen + 1 > (size_t)base)
    break;
   if (dtfs_lx_find(di, (const char *)tmp + at, namelen))
    continue;
   memcpy((u8 *)buffer + w, tmp + at, namelen + 1);
   w += namelen + 1;
  }
  list_for_each_entry(lx, &di->local_xattrs, node) {
   if (lx->removed)
    continue;
   memcpy((u8 *)buffer + w, lx->data, lx->nlen);
   ((u8 *)buffer)[w + lx->nlen] = 0;
   w += lx->nlen + 1;
  }
 }
 mutex_unlock(&di->dir_snap_lock);
 kvfree(tmp);
 return need;
}
/* Empty prefix passes full names unchanged, including system.posix_acl_*.
 * Kernel ACL handlers below provide the actual VFS permission interpretation. */
static const struct xattr_handler dtfs_xattr_handler = {
 .prefix = "",
 .get = dtfs_xattr_get,
 .set = dtfs_xattr_set,
};
static int dtfs_charge_acl(struct inode *inode, unsigned int entries, u64 *charge)
{
 u64 bytes=sizeof(struct posix_acl)+(u64)entries*sizeof(struct posix_acl_entry);
 int ret;
 if(entries>8192 || bytes>128*1024)return -E2BIG;
 *charge=roundup_pow_of_two(bytes);
 ret=dtfs_charge_admit(DTFS_SB(inode->i_sb),*charge,false);
 return ret;
}
static void dtfs_acl_replace_charge(struct inode *inode, int type, u64 new_charge)
{
 struct dtfs_inode *di = DTFS_I(inode);
 atomic64_t *slot = (type == ACL_TYPE_ACCESS) ?
                    &di->acl_access_charge : &di->acl_default_charge;
 s64 prev = atomic64_xchg(slot, (s64)new_charge);

 if (prev > 0) {
  dtfs_atomic64_clamp_sub(&di->acl_charge, (u64)prev, false);
  dtfs_unreserve(DTFS_SB(inode->i_sb), (u64)prev);
 }
 if (new_charge)
  atomic64_add((s64)new_charge, &di->acl_charge);
}
static struct posix_acl *dtfs_get_acl_inode(struct inode *inode, int type)
{
 const char *name = type == ACL_TYPE_ACCESS ? XATTR_NAME_POSIX_ACL_ACCESS : XATTR_NAME_POSIX_ACL_DEFAULT;
 struct posix_acl *acl;
 void *value;
 size_t buf_sz = 4096;
 ssize_t len;
 int entries, ret;
 u64 charge;
 if (dtfs_journal_ok(DTFS_SB(inode->i_sb))) {
  struct dtfs_inode *di = DTFS_I(inode);
  bool no_local_acl = false;

  mutex_lock(&di->dir_snap_lock);
  if (di->ino_local && list_empty(&di->local_xattrs))
   no_local_acl = true;
  mutex_unlock(&di->dir_snap_lock);
  if (no_local_acl)
   return NULL;
 }
 /* v0.3: 4 KiB fast buffer + kvmalloc fallback (eliminates 64 KiB order-4 kmalloc). */
 if (dtfs_charge_admit(DTFS_SB(inode->i_sb), buf_sz, false))
  return ERR_PTR(-EBUSY);
 value = kmalloc(buf_sz, GFP_NOFS | __GFP_NORETRY);
 if (!value) {
  dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
  return ERR_PTR(-ENOMEM);
 }
 len = dtfs_xattr_read_view(inode, name, value, buf_sz);
 if (len == -ERANGE) {
  kfree(value);
  dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
  buf_sz = XATTR_SIZE_MAX;
  if (dtfs_charge_admit(DTFS_SB(inode->i_sb), buf_sz, false))
   return ERR_PTR(-EBUSY);
  value = kvmalloc(buf_sz, GFP_NOFS | __GFP_NOWARN);
  if (!value) {
   dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
   return ERR_PTR(-ENOMEM);
  }
  len = dtfs_xattr_read_view(inode, name, value, buf_sz);
 }
 if (len == -ENODATA || len == -EOPNOTSUPP) {
  kvfree(value);
  dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
  return NULL;
 }
 if (len < 0) {
  kvfree(value);
  dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
  return ERR_PTR(len);
 }
 entries = posix_acl_xattr_count(len);
 if (entries < 0) {
  kvfree(value);
  dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
  return ERR_PTR(entries);
 }
 ret = dtfs_charge_acl(inode, entries, &charge);
 if (ret) {
  kvfree(value);
  dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
  return ERR_PTR(ret);
 }
 acl = posix_acl_from_xattr(&init_user_ns, value, len);
 if (IS_ERR_OR_NULL(acl))
  dtfs_unreserve(DTFS_SB(inode->i_sb), charge);
 else
  dtfs_acl_replace_charge(inode, type, charge);
 kvfree(value);
 dtfs_unreserve(DTFS_SB(inode->i_sb), buf_sz);
 return acl;
}
static struct posix_acl *dtfs_get_acl(struct mnt_idmap *idmap, struct dentry *dentry, int type)
{
 return dtfs_get_acl_inode(d_inode(dentry), type);
}
/* 6.8 contract: posix_acl_create() looks the parent's ACL up through
 * ->get_inode_acl(inode, type, rcu), not through the dentry-based
 * ->get_acl.  Without this callback every default-ACL inheritance silently
 * saw "no ACL" (posix_acl_create masks the mode with the umask and returns
 * no child ACL), which is why the B01 acl.default_child row stayed bare. */
static struct posix_acl *dtfs_get_inode_acl(struct inode *inode, int type, bool rcu)
{
 if (rcu)
  return ERR_PTR(-ECHILD);
 return dtfs_get_acl_inode(inode, type);
}
static int dtfs_set_acl(struct mnt_idmap *idmap, struct dentry *dentry, struct posix_acl *acl, int type)
{
 struct inode *inode = d_inode(dentry);
 const char *name = type == ACL_TYPE_ACCESS ? XATTR_NAME_POSIX_ACL_ACCESS : XATTR_NAME_POSIX_ACL_DEFAULT;
 void *value = NULL;
 int size = 0, ret;
 u64 charge=0;
 umode_t mode = inode->i_mode;
 if (type == ACL_TYPE_DEFAULT && !S_ISDIR(inode->i_mode))
  return acl ? -EACCES : 0;
 if (type == ACL_TYPE_ACCESS) {
  ret = posix_acl_update_mode(idmap, inode, &mode, &acl);
  if (ret)
   return ret;
 }
 if (acl) {
  size = posix_acl_xattr_size(acl->a_count);
  if (size > XATTR_SIZE_MAX)
   return -E2BIG;
  ret=dtfs_charge_admit(DTFS_SB(inode->i_sb),size,false);
  if(ret)return ret;
  value = kmalloc(size, GFP_NOFS | __GFP_NORETRY);
  if (!value){dtfs_unreserve(DTFS_SB(inode->i_sb),size);return -ENOMEM;}
  ret = posix_acl_to_xattr(&init_user_ns, acl, value, size);
  if (ret < 0) {
   kfree(value);
   if (value)
    dtfs_unreserve(DTFS_SB(inode->i_sb), size);
   return ret;
  }
 }
 if(acl){
  ret=dtfs_charge_acl(inode,acl->a_count,&charge);
  if(ret){kfree(value);if(value)dtfs_unreserve(DTFS_SB(inode->i_sb),size);return ret;}
 }
 ret = dtfs_xattr_store(inode, name, value, size, 0);
 kfree(value);
  if(value)dtfs_unreserve(DTFS_SB(inode->i_sb),size);
 if(ret == -ENODATA && !acl)ret=0;
 if(!ret && type==ACL_TYPE_ACCESS){
  struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

  if (dtfs_local_dir_fastpath(sbi) && sbi->fsync_memory) {
   /* Same local-authority rule as dtfs_setattr: apply locally and let the
    * attr_sync queue (single sender, strict queue order) carry the mode to
    * the server, so an older queued chmod cannot land after this newer
    * ACL-derived mode. */
   struct iattr attr = { .ia_valid = ATTR_MODE, .ia_mode = mode };

   inode->i_mode = (inode->i_mode & S_IFMT) | (mode & 07777);
   inode_set_ctime_to_ts(inode, current_time(inode));
   dtfs_attr_sync_enqueue(sbi, inode, &attr);
  } else {
   struct dtfs_setattr wire={.valid=cpu_to_be32(1),.mode=cpu_to_be32(mode&07777)};
   struct dtfs_stat stat;size_t reply_len;
   ret=dtfs_rpc(inode->i_sb,DTFS_SETATTR,inode->i_ino,0,0,0,0,&wire,sizeof(wire),&stat,sizeof(stat),&reply_len);
   if(!ret && reply_len!=sizeof(stat))ret=-EPROTO;
   if(!ret)ret=dtfs_apply_stat(inode,&stat);
  }
 }
 if (!ret) {
  inode->i_mode = mode;
  if (dtfs_is_single_writer(DTFS_SB(inode->i_sb))) {
   set_cached_acl(inode, type, acl);
   dtfs_acl_replace_charge(inode, type, charge);
  } else {
   if (charge)
    dtfs_unreserve(DTFS_SB(inode->i_sb), charge);
   forget_cached_acl(inode, type);
  }
 } else {
  if (charge)
   dtfs_unreserve(DTFS_SB(inode->i_sb), charge);
  forget_cached_acl(inode, type);
 }
 return ret;
}
static const struct xattr_handler *dtfs_xattr_handlers[] = {
 &nop_posix_acl_access,
 &nop_posix_acl_default,
 &dtfs_xattr_handler,
 NULL,
};
static const struct inode_operations dtfs_dir_iops = {
 .lookup = dtfs_lookup, .atomic_open=dtfs_atomic_open, .create = dtfs_create, .mkdir = dtfs_mkdir, .tmpfile=dtfs_tmpfile,
 .mknod = dtfs_mknod, .unlink = dtfs_unlink, .rmdir = dtfs_rmdir,
 .rename = dtfs_rename, .link = dtfs_link, .symlink = dtfs_symlink,
 .getattr = dtfs_getattr, .setattr = dtfs_setattr, .update_time=dtfs_update_time,
 .listxattr = dtfs_listxattr, .get_acl = dtfs_get_acl,
 .get_inode_acl = dtfs_get_inode_acl, .set_acl = dtfs_set_acl,
};
static const struct inode_operations dtfs_file_iops = {
 .getattr = dtfs_getattr, .setattr = dtfs_setattr, .update_time=dtfs_update_time,
 .listxattr = dtfs_listxattr, .get_acl = dtfs_get_acl,
 .get_inode_acl = dtfs_get_inode_acl, .set_acl = dtfs_set_acl,
};
static const struct inode_operations dtfs_link_iops = {
 .get_link = dtfs_get_link, .getattr = dtfs_getattr, .setattr = dtfs_setattr, .update_time=dtfs_update_time,
 .listxattr = dtfs_listxattr,
};
static const struct file_operations dtfs_file_fops = {
 .owner = THIS_MODULE, .open = dtfs_open, .release = dtfs_release,
 .read_iter = dtfs_read_iter, .write_iter = dtfs_write_iter,
 .fsync = dtfs_fsync, .llseek = dtfs_llseek, .mmap = dtfs_mmap,
 .fallocate = dtfs_fallocate, .splice_read = filemap_splice_read,
 .splice_write = iter_file_splice_write,
 .remap_file_range = dtfs_remap_file_range,
 .copy_file_range = dtfs_copy_file_range,
 .flock = dtfs_flock,
 .lock = dtfs_lock,
 .unlocked_ioctl = dtfs_ioctl,
 .compat_ioctl = dtfs_ioctl,
};
static const struct file_operations dtfs_dir_fops = {
 .owner = THIS_MODULE, .iterate_shared = dtfs_iterate,
 .llseek = generic_file_llseek, .fsync = dtfs_fsync,
 .read = generic_read_dir,
 .unlocked_ioctl = dtfs_ioctl,
 .compat_ioctl = dtfs_ioctl,
};
/* One USAGE(43) query for statfs used: true only on a well-formed reply. */
static bool dtfs_statfs_usage_query(struct super_block *sb, u64 ino,
                                    struct dtfs_usage_reply *usage)
{
 size_t ulen = 0;
 int ret = dtfs_rpc(sb, DTFS_USAGE, ino, 0, 0, 0, 0, NULL, 0,
                    usage, sizeof(*usage), &ulen);
 return !ret && ulen == sizeof(*usage);
}
static int dtfs_statfs(struct dentry *dentry, struct kstatfs *stat)
{
 struct dtfs_sb *sbi = DTFS_SB(dentry->d_sb);
 __be64 values[7];
 size_t len;
 int ret = dtfs_rpc(dentry->d_sb, DTFS_STATFS, 0, 0, 0, 0, 0, NULL, 0,
                    values, sizeof(values), &len);
 if (ret)
  return ret;
 if (len != sizeof(values))
  return -EPROTO;
 /* Default: the DTFS magic.  An explicit report_fstype= mount option swaps
  * in a well-known SUPER_MAGIC (and a stable f_fsid) so consumers that gate
  * on the backing filesystem type accept the mount; ordinary mounts are
  * byte-identical to the pre-option behaviour. */
 stat->f_type = sbi->report_fstype ? sbi->report_fstype : DTFS_MAGIC;
 if (sbi->report_fstype) {
  stat->f_fsid.val[0] = (u32)sbi->report_fsid;
  stat->f_fsid.val[1] = (u32)(sbi->report_fsid >> 32);
 }
 stat->f_blocks = be64_to_cpu(values[0]);
 stat->f_bfree = be64_to_cpu(values[1]);
 stat->f_bavail = be64_to_cpu(values[2]);
 /* K-14 (2026-11-16 user ruling): df's used reflects a mount subtree, from
  * the server's directory-usage cache (60 s TTL, minute-level error
  * allowed).  The 1024 TiB total is unchanged; the store-wide used stays on
  * /proc.  A cold cache (WARMING) shows zero used — the value is not known
  * yet, and capacity pressure never surfaces here (K-08/K-09).
  *
  * statfs_usage=path (prd/csi-per-pv-df.md, U4): VFS hands statfs the
  * queried path's dentry, and a csidata PV is a bind of /.csidata/<id8>, so
  * using the queried directory's own ino makes df per-PV.  The default
  * (mount_root) is byte-identical to the pre-option behaviour.  Fallback
  * chain: non-directory dentry -> mount root; path USAGE failure -> mount
  * root; missing CAP / old server -> the STATFS reply's store-wide values. */
 if (sbi->caps_done && (sbi->caps_granted & DTFS_CAP_USAGE)) {
  struct dtfs_usage_reply usage;
  struct inode *inode = d_inode(dentry);
  u64 usage_ino = sbi->root_ino;
  bool uok;
  if (sbi->statfs_usage == DTFS_STATFS_USAGE_PATH && inode &&
      S_ISDIR(inode->i_mode))
   usage_ino = inode->i_ino;
  uok = dtfs_statfs_usage_query(dentry->d_sb, usage_ino, &usage);
  if (!uok && usage_ino != sbi->root_ino)
   uok = dtfs_statfs_usage_query(dentry->d_sb, sbi->root_ino, &usage);
  if (uok) {
   u32 ustate = be32_to_cpu(usage.state);
   if (ustate != DTFS_USAGE_WARMING) {
    u64 bsize = be64_to_cpu(values[5]);
    u64 used_blocks = bsize ?
     DIV_ROUND_UP_ULL(be64_to_cpu(usage.used_bytes), bsize) : 0;
    if (used_blocks > stat->f_blocks)
     used_blocks = stat->f_blocks;
    stat->f_bfree = stat->f_blocks - used_blocks;
    stat->f_bavail = stat->f_bfree;
   } else {
    stat->f_bfree = stat->f_blocks;
    stat->f_bavail = stat->f_blocks;
   }
  }
 }
 stat->f_files = be64_to_cpu(values[3]);
 stat->f_ffree = be64_to_cpu(values[4]);
 stat->f_bsize = be64_to_cpu(values[5]);
 stat->f_namelen = be64_to_cpu(values[6]);
 return 0;
}
/* Flush inodes with dirty pages by walking the VFS inode list instead of the
 * module's dirty list: the list can legitimately miss an inode whose pages
 * were redirtied while writeback was in flight (folio_mark_dirty
 * short-circuits when the dirty flag is already set, so the dirty_folio hook
 * that re-lists never runs), and the umount barrier must be authoritative —
 * an inode dropped at eviction is data loss.
 * Bounded per call: at most DTFS_BARRIER_BATCH inodes per pass and
 * DTFS_BARRIER_PASSES passes; a call that leaves dirty inodes behind returns
 * -EBUSY so the caller's interruptible sleep paces the next round.  An
 * unbounded rescan-from-head here pinned a CPU into a soft lockup once a
 * real workload left thousands of inodes dirty at umount. */
#define DTFS_BARRIER_BATCH 32U
#define DTFS_BARRIER_PASSES 8U
static int dtfs_flush_sb_inodes(struct super_block *sb)
{
 struct inode *batch[DTFS_BARRIER_BATCH];
 struct inode *inode;
 unsigned int pass, count, i;
 int ret = 0;

 for (pass = 0; pass < DTFS_BARRIER_PASSES && !ret; pass++) {
  count = 0;
  spin_lock(&sb->s_inode_list_lock);
  list_for_each_entry(inode, &sb->s_inodes, i_sb_list) {
   if (count == DTFS_BARRIER_BATCH)
    break;
   if (mapping_tagged(inode->i_mapping, PAGECACHE_TAG_DIRTY) &&
       igrab(inode))
    batch[count++] = inode;
  }
  spin_unlock(&sb->s_inode_list_lock);
  if (!count)
   return 0;
  for (i = 0; i < count; i++) {
   if (!ret) {
    int err = filemap_fdatawrite(batch[i]->i_mapping);

    if (!err)
     err = filemap_fdatawait(batch[i]->i_mapping);
    if (err)
     ret = err;
   }
   iput(batch[i]);
  }
  if (count < DTFS_BARRIER_BATCH)
   return ret;
 }
 return ret ? ret : -EBUSY;
}

static int dtfs_sync_fs(struct super_block *sb, int wait)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 unsigned long deadline = dtfs_pressure_deadline();
 /* D3: the advisory sync/syncfs path gives up after drain_sync_fail_ms once
  * the drain is STALLED (retryable EBUSY, no UNSAFE); the umount-side bound
  * stays D4's alone. */
 unsigned long stall_deadline =
  jiffies + msecs_to_jiffies(clamp_t(unsigned int,
                                     READ_ONCE(dtfs_drain_sync_fail_ms),
                                     100U, 60000U));
 unsigned long op_start = jiffies;
 bool waited = false;
 int ret;
 if (!wait || !sb->s_root)
  return 0;
 /* Cache-first: sync/syncfs are advisory; only the umount path (which sets
  * flush_on_sync in kill_sb before generic_shutdown_super) must flush. */
 if (dtfs_cache_first(sbi) && !READ_ONCE(sbi->flush_on_sync))
  return 0;
 /* Metadata journal first: the server-side namespace must include every
  * local create/rename before the data frames that reference them. */
 if (READ_ONCE(sbi->flush_on_sync) && sbi->journal_initialized) {
  int jret = dtfs_journal_sync(sbi);

  if (jret && !sbi->stopping)
   return jret;
 }
 /* Umount barrier, step 1: quiesce the dirty workers and drain in-flight
  * async writeback jobs.  A worker pops an inode off the list and submits
  * the pages asynchronously; while they sit under writeback they carry no
  * DIRTY tag, so the list looks empty and dtfs_dirty_pending() would let
  * the barrier declare success — then the drained job redirties the pages
  * and eviction drops them (observed as an evict-dirty WARN).  After this
  * point dirty_add still tracks new pages, it just no longer arms workers. */
 if (READ_ONCE(sbi->flush_on_sync)) {
  int d;
  WRITE_ONCE(sbi->dirty_dispatch_stop, true);
  if (sbi->dirty_workers_initialized) {
   for (d = 0; d < DTFS_DIRTY_WORKERS; d++)
    cancel_delayed_work_sync(&sbi->dirty_workers[d].work);
  }
  if (sbi->wb_wq)
   flush_workqueue(sbi->wb_wq);
 }
 /* G11 W2: a barrier must never let the async lane divert pages to the
  * disk staging area behind its back, and every staged byte accumulated
  * before the barrier must reach the server too. */
 dtfs_stage_barrier_begin(sbi);
 /* The barrier must cover our own page cache first: VFS sync_inodes_sb does
  * not know about the module's dirty list.  Transient writeback failures are
  * retried here, not converted into EIO.  D4: the umount (flush_on_sync)
  * retry is bounded by umount_drain_ms; the advisory sync path keeps the
  * pressure deadline. */
 {
  unsigned long drain_deadline =
   jiffies + msecs_to_jiffies(READ_ONCE(sbi->umount_drain_ms));
  bool umount_flush = READ_ONCE(sbi->flush_on_sync);

  /* D4: same fast-fail latch as the kill_sb barrier. */
  if (umount_flush)
   WRITE_ONCE(sbi->drain_deadline, drain_deadline);
  for (;;) {
  /* Staged bytes predate every dirty page: upload them first. */
  ret = dtfs_stage_drain_all(sbi);
  if (!ret)
   ret = dtfs_flush_sb_inodes(sb);
  if (!ret)
   ret = dtfs_flush_dirty(sb, true);
  if (!ret && dtfs_dirty_pending(sb)) {
   /* A writeback round that only redirtied must not fake a barrier. */
   ret = -EBUSY;
  }
  if (!ret && atomic_read(&sbi->stage.fifo_count) > 0)
   ret = -EBUSY;   /* a staging publish raced this barrier's scan */
  if (!ret)
   break;
  if (!dtfs_wb_retryable(ret)) {
   dtfs_stage_barrier_end(sbi);
   if (umount_flush)
    WRITE_ONCE(sbi->drain_deadline, 0);
   return ret;
  }
  if (dtfs_journal_tripped_err(sbi)) {
   dtfs_stage_barrier_end(sbi);
   if (umount_flush) {
    dtfs_umount_drain_giveup(sbi, "sync_fs_journal_unreachable", op_start);
    WRITE_ONCE(sbi->drain_deadline, 0);
   }
   return ret;
  }
  /* R9 (user directive 2026-11-12): the umount barrier must not give up at
   * the pressure deadline and silently drop linked dirty data when the
   * server budget is exhausted — it keeps waiting (interruptible sleeps, so
   * an operator signal still aborts and a pending kill merely forces the
   * drop) until internal reclamation (zombie grace expiry, deletes,
   * truncates on the server) frees space and the flush lands.  The
   * advisory sync/syncfs path keeps its bounded deadline. */
  if ((!READ_ONCE(sbi->flush_on_sync) && time_after_eq(jiffies, deadline)) ||
      (!READ_ONCE(sbi->flush_on_sync) && dtfs_drain_stalled(sbi) &&
       time_after_eq(jiffies, stall_deadline)) ||
      (READ_ONCE(sbi->flush_on_sync) && time_after_eq(jiffies, drain_deadline)) ||
      signal_pending(current)) {
   dtfs_pressure_report(sbi, DTFS_PRESSURE_FSYNC,
                        jiffies_to_msecs(jiffies - op_start), 0);
   if (waited)
    dtfs_pressure_note_wait(sbi, op_start);
   /* D4: only the umount-side retry is an abandoned drain; the advisory
    * sync deadline is a normal retryable stop and must not pin the
    * module. */
   if (umount_flush) {
    dtfs_umount_drain_giveup(sbi, "sync_fs_drain_timeout", op_start);
    WRITE_ONCE(sbi->drain_deadline, 0);
   }
   dtfs_stage_barrier_end(sbi);
   return ret;
  }
  waited = true;
  dtfs_pressure_maybe_report(sbi, DTFS_PRESSURE_FSYNC, op_start, 0);
  wait_event_interruptible_timeout(dtfs_pool.budget_wait, false,
                                   msecs_to_jiffies(20));
  }
  if (umount_flush)
   WRITE_ONCE(sbi->drain_deadline, 0);
 }
 if (waited)
  dtfs_pressure_note_wait(sbi, op_start);
 if (sbi->has_data_channel && !READ_ONCE(sbi->stopping)) {
  if (sbi->wb_wq)
   flush_workqueue(sbi->wb_wq);
  if (sbi->journal_initialized) {
   ret = dtfs_journal_sync(sbi);
   if (ret && !READ_ONCE(sbi->stopping)) {
    dtfs_stage_barrier_end(sbi);
    return ret;
   }
  }
  ret = dtfs_data_barrier(sbi, 0, DTFS_BARRIER_FLUSH, 0);
  if (ret) {
   dtfs_stage_barrier_end(sbi);
   return ret;
  }
 }
 ret = dtfs_empty(d_inode(sb->s_root), DTFS_FSYNC, 0);
 dtfs_stage_barrier_end(sbi);
 return ret;
}
static u64 dtfs_stats_mount_id(struct seq_file *seq)
{
 const char *name = NULL;
 u64 id = 0;
 if (seq->file && seq->file->f_path.dentry && seq->file->f_path.dentry->d_parent)
  name = seq->file->f_path.dentry->d_parent->d_name.name;
 if (!name || strncmp(name, "dtfs-", 5) || kstrtou64(name + 5, 10, &id))
  return 0;
 return id;
}
static int dtfs_stats_show(struct seq_file *seq, void *unused)
{
 struct dtfs_sb *sbi, *found = NULL;
 unsigned int op;
 u64 id = dtfs_stats_mount_id(seq);
 mutex_lock(&dtfs_mounts_lock);
 list_for_each_entry(sbi, &dtfs_mounts, mount_node) {
  if (sbi->mount_id == id) {
   found = sbi;
   break;
  }
 }
 if (!found) {
  mutex_unlock(&dtfs_mounts_lock);
  seq_puts(seq, "unmounted 1\n");
  return 0;
 }
 sbi = found;
 /* Identifies which mount this directory belongs to: the probe compares it
  * with stat(2) on the mountpoint (st_dev) to pick the right stats file. */
 seq_printf(seq, "sb_dev %u:%u\n", MAJOR(sbi->sb->s_dev), MINOR(sbi->sb->s_dev));
 {
  u64 hot_write_enter = 0, hot_write_begin = 0, hot_caps_cached = 0;
  int hot_cpu;
  for_each_possible_cpu(hot_cpu) {
   struct dtfs_hotstats *hs = per_cpu_ptr(sbi->hot, hot_cpu);
   hot_write_enter += READ_ONCE(hs->write_enter);
   hot_write_begin += READ_ONCE(hs->write_begin);
   hot_caps_cached += READ_ONCE(hs->caps_cached);
  }
  seq_printf(seq, "write_enter %llu\n", hot_write_enter);
  seq_printf(seq, "write_begin %llu\n", hot_write_begin);
  seq_printf(seq, "caps_cached %llu\n", hot_caps_cached);
 }
 seq_printf(seq, "read_buffer %lld\n", atomic64_read(&sbi->ev_read_buffer));
 seq_printf(seq, "cohort_batches %lld\n", atomic64_read(&sbi->ev_cohort_batches));
 seq_printf(seq, "wb_frames %lld\n", atomic64_read(&sbi->ev_wb_frames));
 /* W2 write-frame geometry: the configured ceiling, the wire ceiling the
  * current server grant allows, and the census of acknowledged frames. */
 seq_printf(seq, "wb_frame_bytes %u\n", sbi->wb_frame_bytes);
 seq_printf(seq, "wb_frame_eff %zu\n", dtfs_wb_frame_max(sbi));
 seq_printf(seq, "wb_frame_max_bytes %lld\n",
            atomic64_read(&sbi->ev_wb_frame_max_bytes));
 seq_printf(seq, "wb_frame_big %lld\n", atomic64_read(&sbi->ev_wb_frame_big));
 seq_printf(seq, "wb_frame_shrink %lld\n", atomic64_read(&sbi->ev_wb_frame_shrink));
 seq_printf(seq, "wb_opens %lld\n", atomic64_read(&sbi->ev_wb_open));
 seq_printf(seq, "reserve_waits %lld\n", atomic64_read(&sbi->ev_reserve_wait));
 seq_printf(seq, "reserve_busy %lld\n", atomic64_read(&sbi->ev_reserve_busy));
 seq_printf(seq, "meta_admit_bounded %lld\n",
            atomic64_read(&sbi->ev_meta_admit_bounded));
 seq_printf(seq, "meta_evictions %lld\n",
            atomic64_read(&sbi->ev_meta_evictions));
 seq_printf(seq, "digest_xattr_gets %lld\n", atomic64_read(&sbi->ev_digest_gets));
 seq_printf(seq, "digest_xattr_lazy_sets %lld\n",
            atomic64_read(&sbi->ev_digest_lazy_sets));
 seq_printf(seq, "digest_xattr_eager_sets %lld\n",
            atomic64_read(&sbi->ev_digest_eager_sets));
 seq_printf(seq, "digest_xattr_drops %lld\n", atomic64_read(&sbi->ev_digest_drops));
 seq_printf(seq, "digest_xattr_oversize %lld\n",
            atomic64_read(&sbi->ev_digest_oversize));
 seq_printf(seq, "digest_evict %lld\n", atomic64_read(&sbi->ev_digest_evict));
 seq_printf(seq, "digest_xattr_srv_reads %lld\n",
            atomic64_read(&sbi->ev_digest_srv_reads));
 seq_printf(seq, "digest_xattr_ver_sets %lld\n",
            atomic64_read(&sbi->ev_digest_ver_sets));
 seq_printf(seq, "digest_xattr_ver_rejects %lld\n",
            atomic64_read(&sbi->ev_digest_ver_rejects));
 seq_printf(seq, "meta_admit_ms %u\n", READ_ONCE(dtfs_meta_admit_ms));
 seq_printf(seq, "evict_dirty %lld\n", atomic64_read(&sbi->ev_evict_dirty));
 seq_printf(seq, "evict_wb %lld\n", atomic64_read(&sbi->ev_evict_wb));
 seq_printf(seq, "evict_residual %lld\n", atomic64_read(&sbi->ev_evict_residual));
 seq_printf(seq, "dirty_noigrab %lld\n", atomic64_read(&sbi->ev_dirty_noigrab));
 seq_printf(seq, "unload_unsafe %d\n",
            ((sbi->budget && atomic_read(&sbi->budget->unsafe)) ||
             atomic_read(&dtfs_unload_unsafe_global)) ? 1 : 0);
 seq_printf(seq, "dirty_closed %lld\n", atomic64_read(&sbi->ev_dirty_closed));
 /* D3: dirty watermark, throttle and drain-rate observability.  The
  * *_dyn pair is the adaptive threshold admission actually uses; the
  * plain pair is kept for the A23 gate's contract. */
 seq_printf(seq, "dirty_bytes %lld\n", atomic64_read(&dtfs_pool.dirty_bytes));
 seq_printf(seq, "mount_dirty_bytes %lld\n",
            sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0LL);
 seq_printf(seq, "mount_wb_inflight_bytes %lld\n",
            sbi->budget ? atomic64_read(&sbi->budget->wb_inflight_bytes) : 0LL);
 seq_printf(seq, "fair_dirty_cap %llu\n", dtfs_fair_dirty_cap(sbi));
 seq_printf(seq, "active_writers %d\n", atomic_read(&dtfs_pool.active_writers));
 seq_printf(seq, "prov_scan_entries %lld\n",
            atomic64_read(&dtfs_pool.prov_scan_entries));
 seq_printf(seq, "rcache_scan_entries %lld\n",
            atomic64_read(&dtfs_pool.rcache_scan_entries));
 seq_printf(seq, "host_bw_max_pct %u\n",
            clamp_t(uint, READ_ONCE(dtfs_host_max_bw_percent), 1U, 100U));
 seq_printf(seq, "host_bw_link_mbps %llu\n",
            READ_ONCE(dtfs_host_link_mbps) ?
            (u64)READ_ONCE(dtfs_host_link_mbps) : dtfs_detect_link_mbps(false));
 seq_printf(seq, "host_bw_effective_bps %llu\n",
            dtfs_host_bw_effective_bps(false,
             ipv4_is_loopback(sbi->address.sin_addr.s_addr)));
 seq_printf(seq, "host_bw_rx_bytes %lld\n",
            atomic64_read(&dtfs_pool.host_bw.rx_bytes));
 seq_printf(seq, "host_bw_tx_bytes %lld\n",
            atomic64_read(&dtfs_pool.host_bw.tx_bytes));
 seq_printf(seq, "host_bw_disk_bytes %lld\n",
            atomic64_read(&dtfs_pool.host_bw.disk_bytes));
 seq_printf(seq, "host_bw_throttle_waits %lld\n",
            atomic64_read(&dtfs_pool.host_bw.throttle_waits));
 seq_printf(seq, "host_bw_throttle_ns %lld\n",
            atomic64_read(&dtfs_pool.host_bw.throttle_ns));
 seq_printf(seq, "dirty_high_bytes %llu\n", dtfs_dirty_high_bytes(sbi));
 seq_printf(seq, "dirty_low_bytes %llu\n", dtfs_dirty_low_bytes(sbi));
 seq_printf(seq, "dirty_high_bytes_dyn %llu\n", dtfs_dirty_high_bytes(sbi));
 seq_printf(seq, "dirty_low_bytes_dyn %llu\n", dtfs_dirty_low_bytes(sbi));
 seq_printf(seq, "dirty_hard_bytes %llu\n", dtfs_dirty_hard_bytes(sbi));
 seq_printf(seq, "dirty_pending_bytes %llu\n", dtfs_dirty_pending_bytes());
 seq_printf(seq, "wb_inflight_bytes %lld\n", atomic64_read(&dtfs_pool.wb_inflight_bytes));
 seq_printf(seq, "drain_state %d\n", atomic_read(&sbi->drain_state));
 seq_printf(seq, "pool_drain_state %d\n", atomic_read(&dtfs_pool.drain_state));
 seq_printf(seq, "drain_rate_bps %lld\n", atomic64_read(&dtfs_pool.drain_rate_bps));
 seq_printf(seq, "mount_drain_rate_bps %lld\n", atomic64_read(&sbi->drain_rate_bps));
 seq_printf(seq, "drain_stall_events %lld\n", atomic64_read(&sbi->drain_stall_events));
 seq_printf(seq, "drain_recover_events %lld\n", atomic64_read(&sbi->drain_recover_events));
 seq_printf(seq, "pool_drain_stall_events %lld\n", atomic64_read(&dtfs_pool.drain_stall_events));
 seq_printf(seq, "pool_drain_recover_events %lld\n", atomic64_read(&dtfs_pool.drain_recover_events));
 seq_printf(seq, "wb_active %d\n", atomic_read(&sbi->wb_active));
 seq_printf(seq, "wb_jobs %d\n", atomic_read(&sbi->wb_jobs));
 seq_printf(seq, "drain_stall_ms %u\n", READ_ONCE(dtfs_drain_stall_ms));
 seq_printf(seq, "admit_fast_busy %lld\n", atomic64_read(&dtfs_pool.admit_fast_busy));
 seq_printf(seq, "direct_admit_busy %lld\n", atomic64_read(&dtfs_pool.direct_admit_busy));
 seq_printf(seq, "wb_defer_skips %lld\n", atomic64_read(&dtfs_pool.wb_defer_skips));
 seq_printf(seq, "meta_gate_timeout %lld\n", atomic64_read(&dtfs_pool.meta_gate_timeout));
 seq_printf(seq, "reclaim_forced %lld\n", atomic64_read(&dtfs_pool.reclaim_forced));
 seq_printf(seq, "dirty_account_clamp %lld\n", atomic64_read(&dtfs_pool.dirty_account_clamp));
 seq_printf(seq, "dirty_quota_bypass %lld\n", atomic64_read(&sbi->ev_dirty_quota_bypass));
 seq_printf(seq, "dirty_ingress_waits %lld\n", atomic64_read(&dtfs_pool.dirty_ingress_waits));
 seq_printf(seq, "dirty_ingress_wait_ms %lld\n", atomic64_read(&dtfs_pool.dirty_ingress_wait_ms));
 seq_printf(seq, "dirty_ingress_bps %llu\n", dtfs_dirty_ingress_rate());
 seq_printf(seq, "dirty_throttle %lld\n", atomic64_read(&sbi->ev_dirty_throttle));
 seq_printf(seq, "dirty_throttle_ms %lld\n", atomic64_read(&sbi->ev_dirty_throttle_ms));
 seq_printf(seq, "wb_drained_bytes %lld\n", atomic64_read(&sbi->ev_wb_drained_bytes));
 seq_printf(seq, "wb_redirty_bytes %lld\n", atomic64_read(&sbi->ev_wb_redirty_bytes));
 seq_printf(seq, "wb_drained_bytes_node %lld\n", atomic64_read(&dtfs_pool.wb_drained_bytes));
 seq_printf(seq, "dirty_relist %lld\n", atomic64_read(&sbi->ev_dirty_relist));
 seq_printf(seq, "lookup_open_err %lld\n", atomic64_read(&sbi->ev_lookup_open_err));
 seq_printf(seq, "open_err %lld\n", atomic64_read(&sbi->ev_open_err));
 seq_printf(seq, "stat_shrink_kept %lld\n", atomic64_read(&sbi->ev_stat_shrink_kept));
 seq_printf(seq, "wb_skip_eof %lld\n", atomic64_read(&sbi->ev_wb_skip_eof));
 seq_printf(seq, "wb_eagain_single %lld\n", atomic64_read(&sbi->ev_wb_eagain_single));
 seq_printf(seq, "wb_eagain_batch %lld\n", atomic64_read(&sbi->ev_wb_eagain_batch));
 seq_printf(seq, "read_short_in_size %lld\n", atomic64_read(&sbi->ev_read_short_in_size));
 seq_printf(seq, "iget_new %lld\n", atomic64_read(&sbi->ev_iget_new));
 seq_printf(seq, "pressure_waits %lld\n", atomic64_read(&sbi->ev_pressure_waits));
 seq_printf(seq, "pressure_wait_ms_total %lld\n", atomic64_read(&sbi->ev_pressure_wait_ms_total));
 seq_printf(seq, "pressure_wait_ms_max %lld\n", atomic64_read(&sbi->ev_pressure_wait_ms_max));
 seq_printf(seq, "live_inodes %lld\n", atomic64_read(&sbi->budget->inodes_live));
 seq_printf(seq, "dirty_inodes %u\n", READ_ONCE(sbi->dirty_count));
 /* A06-C2: age of the oldest dirty inode's current episode (0 = clean). */
 seq_printf(seq, "oldest_dirty_age_ms %llu\n", dtfs_dirty_oldest_age_ms(sbi));
 seq_printf(seq, "wb_queued %d\n", atomic_read(&sbi->wb_queued));
 seq_printf(seq, "wb_errors %lld\n", atomic64_read(&sbi->ev_wb_errors));
 seq_printf(seq, "transport_errors %lld\n",
            atomic64_read(&sbi->ev_transport_errors));
 seq_printf(seq, "reconnect_retries %lld\n",
            atomic64_read(&sbi->ev_reconnect_retries));
 seq_printf(seq, "server_refusal_resends %lld\n",
            atomic64_read(&sbi->ev_server_refusal_resends));
 seq_printf(seq, "wb_gone %lld\n", atomic64_read(&sbi->ev_wb_gone));
 seq_printf(seq, "wb_dropped_unlinked %lld\n", atomic64_read(&sbi->ev_wb_dropped_unlinked));
 seq_printf(seq, "meta_batch_ok %u\n", sbi->meta_batch_ok ? 1U : 0U);
 seq_printf(seq, "meta_batches %lld\n", atomic64_read(&sbi->ev_meta_batches));
 seq_printf(seq, "meta_items %lld\n", atomic64_read(&sbi->ev_meta_items));
 seq_printf(seq, "reclaim_freed %lld\n", atomic64_read(&sbi->ev_reclaim_freed));
 seq_printf(seq, "budget_resets %lld\n", atomic64_read(&sbi->ev_budget_resets));
 seq_printf(seq, "charge_forced %lld\n", atomic64_read(&sbi->ev_charge_forced));
 seq_printf(seq, "close_wb_err %lld\n", atomic64_read(&sbi->ev_close_wb_err));
 seq_printf(seq, "close_sync %lld\n", atomic64_read(&sbi->ev_close_sync));
 seq_printf(seq, "close_dropped %lld\n", atomic64_read(&sbi->ev_close_dropped));
 seq_printf(seq, "close_deferred %lld\n", atomic64_read(&sbi->ev_close_deferred));
 seq_printf(seq, "close_deferred_forced %lld\n", atomic64_read(&sbi->ev_close_deferred_forced));
 seq_printf(seq, "close_err %lld\n", atomic64_read(&sbi->ev_close_err));
 seq_printf(seq, "discard_queued %lld\n", atomic64_read(&sbi->ev_discard_queued));
 seq_printf(seq, "discard_sent %lld\n", atomic64_read(&sbi->ev_discard_sent));
 seq_printf(seq, "discard_dropped %lld\n", atomic64_read(&sbi->ev_discard_dropped));
 seq_printf(seq, "open_emfile %lld\n", atomic64_read(&sbi->ev_open_emfile));
 seq_printf(seq, "emfile_backoff %lld\n", atomic64_read(&sbi->ev_emfile_backoff));
 seq_printf(seq, "wb_stale_retries %lld\n", atomic64_read(&sbi->ev_wb_stale_retries));
 seq_printf(seq, "wb_open_err %lld\n", atomic64_read(&sbi->ev_wb_open_err));
 seq_printf(seq, "wb_enoent %lld\n", atomic64_read(&sbi->ev_wb_enoent));
 seq_printf(seq, "pin_opened %lld\n", atomic64_read(&sbi->ev_pin_opened));
 seq_printf(seq, "pin_failed %lld\n", atomic64_read(&sbi->ev_pin_failed));
 seq_printf(seq, "pin_parked %lld\n", atomic64_read(&sbi->ev_pin_parked));
 seq_printf(seq, "open_enoent %lld\n", atomic64_read(&sbi->ev_open_enoent));
 seq_printf(seq, "open_pinned %lld\n", atomic64_read(&sbi->ev_open_pinned));
 seq_printf(seq, "open_pooled %lld\n", atomic64_read(&sbi->ev_open_pooled));
 seq_printf(seq, "pin_evicted %lld\n", atomic64_read(&sbi->ev_pin_evicted));
 seq_printf(seq, "rename_target_absent %lld\n", atomic64_read(&sbi->ev_rename_target_absent));
 seq_printf(seq, "read_abandoned %lld\n", atomic64_read(&sbi->ev_read_abandoned));
 seq_printf(seq, "recv_ready %lld\n", atomic64_read(&sbi->ev_recv_ready));
 seq_printf(seq, "recv_wait %lld\n", atomic64_read(&sbi->ev_recv_wait));
 seq_printf(seq, "payload_ready %lld\n", atomic64_read(&sbi->ev_payload_ready));
 seq_printf(seq, "payload_wait %lld\n", atomic64_read(&sbi->ev_payload_wait));
 seq_printf(seq, "ovl_xattr_cached %lld\n", atomic64_read(&sbi->ev_ovl_xattr_cached));
 seq_printf(seq, "clone %lld\n", atomic64_read(&sbi->ev_clone));
 seq_printf(seq, "ra_windows %lld\n", atomic64_read(&sbi->ev_ra_windows));
 seq_printf(seq, "ra_read_frames %lld\n", atomic64_read(&sbi->ev_ra_read_frames));
 seq_printf(seq, "ra_reserve_fail %lld\n", atomic64_read(&sbi->ev_ra_reserve_fail));
 seq_printf(seq, "ra_retry_ok %lld\n", atomic64_read(&sbi->ev_ra_retry_ok));
 seq_printf(seq, "ra_declined %lld\n", atomic64_read(&sbi->ev_ra_declined));
 seq_printf(seq, "read_requests %lld\n", atomic64_read(&sbi->ev_read_requests));
 seq_printf(seq, "read_batches %lld\n", atomic64_read(&sbi->ev_read_batches));
 seq_printf(seq, "read_inflight %d\n", atomic_read(&sbi->read_inflight));
 /* B10 w16: plane-dead latch state and its fast-fail census. */
 seq_printf(seq, "read_plane_dead %d\n", dtfs_read_plane_dead(sbi) ? 1 : 0);
 seq_printf(seq, "read_plane_dead_events %lld\n",
            atomic64_read(&sbi->ev_read_plane_dead));
 seq_printf(seq, "read_plane_dead_fails %lld\n",
            atomic64_read(&sbi->ev_read_plane_dead_fails));
 seq_printf(seq, "read_frames_inflight %d\n", atomic_read(&sbi->read_frames_inflight));
 seq_printf(seq, "read_frames_inflight_max %d\n", atomic_read(&sbi->read_frames_inflight_max));
 seq_printf(seq, "lookup_requests %lld\n", atomic64_read(&sbi->ev_lookup_requests));
 seq_printf(seq, "lookup_batches %lld\n", atomic64_read(&sbi->ev_lookup_batches));
 seq_printf(seq, "local_meta %u\n", dtfs_journal_ok(sbi) ? 1U : 0U);
 seq_printf(seq, "local_lookups %lld\n", atomic64_read(&sbi->ev_local_lookup_hits));
 seq_printf(seq, "lookup_refresh_err %lld\n", atomic64_read(&sbi->ev_lookup_refresh_err));
 seq_printf(seq, "local_creates %lld\n", atomic64_read(&sbi->ev_local_creates));
 seq_printf(seq, "journal_enq %lld\n", atomic64_read(&sbi->journal_enq));
 seq_printf(seq, "journal_applied %lld\n", atomic64_read(&sbi->journal_applied));
 seq_printf(seq, "journal_big_ok %u\n", sbi->journal_big_ok ? 1U : 0U);
 seq_printf(seq, "journal_bytes %lld\n", atomic64_read(&sbi->journal_bytes));
 seq_printf(seq, "journal_frames %lld\n", atomic64_read(&sbi->ev_journal_frames));
 seq_printf(seq, "journal_items %lld\n", atomic64_read(&sbi->ev_journal_items));
 seq_printf(seq, "journal_waits %lld\n", atomic64_read(&sbi->ev_journal_waits));
 seq_printf(seq, "journal_gate %lld\n", atomic64_read(&sbi->ev_journal_gate));
 seq_printf(seq, "meta_gate_fastfail %lld\n", atomic64_read(&sbi->ev_meta_gate_fastfail));
 seq_printf(seq, "journal_conn_fails %d\n", atomic_read(&sbi->journal_conn_fails));
 seq_printf(seq, "journal_drop %lld\n", atomic64_read(&sbi->ev_journal_drop));
 seq_printf(seq, "journal_epoch_drop %lld\n", atomic64_read(&sbi->ev_journal_epoch_drop));
 seq_printf(seq, "journal_fenced %lld\n", atomic64_read(&sbi->ev_journal_fenced));
 seq_printf(seq, "journal_conflict %lld\n", atomic64_read(&sbi->ev_journal_conflict));
 seq_printf(seq, "ino_leases %lld\n", atomic64_read(&sbi->ev_ino_leases));
 seq_printf(seq, "ino_collisions %lld\n", atomic64_read(&sbi->ev_ino_collisions));
 seq_printf(seq, "ino_high_water %lld\n", atomic64_read(&sbi->ino_high_water));
 seq_printf(seq, "dir_snapshots %lld\n", atomic64_read(&sbi->ev_snapshots));
 seq_printf(seq, "snap_clone_retry %lld\n", atomic64_read(&sbi->ev_snap_clone_retry));
 seq_printf(seq, "snap_clone_recover %lld\n", atomic64_read(&sbi->ev_snap_clone_recover));
 seq_printf(seq, "lookup_queue_ns %lld\n", atomic64_read(&sbi->ev_lookup_queue_ns));
 seq_printf(seq, "read_queue_ns %lld\n", atomic64_read(&sbi->ev_read_queue_ns));
 seq_printf(seq, "read_queue_ns_max %lld\n", atomic64_read(&sbi->ev_read_queue_ns_max));
 seq_printf(seq, "read_dispatch_ns %lld\n", atomic64_read(&sbi->ev_read_dispatch_ns));
 seq_printf(seq, "read_dispatch_ns_max %lld\n", atomic64_read(&sbi->ev_read_dispatch_ns_max));
 seq_printf(seq, "read_rpc_ns %lld\n", atomic64_read(&sbi->ev_read_rpc_ns));
 seq_printf(seq, "read_rpc_ns_max %lld\n", atomic64_read(&sbi->ev_read_rpc_ns_max));
 seq_printf(seq, "read_rpc_cnt %lld\n", atomic64_read(&sbi->ev_read_rpc_cnt));
 seq_printf(seq, "readbatch_rpc_ns %lld\n", atomic64_read(&sbi->ev_readbatch_rpc_ns));
 seq_printf(seq, "readbatch_rpc_ns_max %lld\n", atomic64_read(&sbi->ev_readbatch_rpc_ns_max));
 seq_printf(seq, "readbatch_rpc_cnt %lld\n", atomic64_read(&sbi->ev_readbatch_rpc_cnt));
 seq_printf(seq, "getattr_local %lld\n", atomic64_read(&sbi->ev_getattr_local));
 seq_printf(seq, "setattr_local %lld\n", atomic64_read(&sbi->ev_setattr_local));
 seq_printf(seq, "setattr_rpc %lld\n", atomic64_read(&sbi->ev_setattr_rpc));
 seq_printf(seq, "attr_sync %lld\n", atomic64_read(&sbi->ev_attr_sync));
 seq_printf(seq, "attr_sync_err %lld\n", atomic64_read(&sbi->ev_attr_sync_err));
 seq_printf(seq, "read_handle_retries %lld\n",
            atomic64_read(&sbi->ev_read_handle_retries));
 seq_printf(seq, "read_handle_retry_err %lld\n",
            atomic64_read(&sbi->ev_read_handle_retry_err));
 seq_printf(seq, "rdp_requests %lld\n", atomic64_read(&sbi->ev_rdp_requests));
 seq_printf(seq, "rdp_inodes %lld\n", atomic64_read(&sbi->ev_rdp_inodes));
 seq_printf(seq, "rdp_skipped %lld\n", atomic64_read(&sbi->ev_rdp_skipped));
 seq_printf(seq, "prefetch_rpc %lld\n", atomic64_read(&sbi->ev_prefetch_rpc));
 seq_printf(seq, "prefetch_fills %lld\n",
            atomic64_read(&sbi->ev_prefetch_entries) +
            atomic64_read(&sbi->ev_prefetch_pages));
 seq_printf(seq, "prefetch_short_prefix %lld\n",
            atomic64_read(&sbi->ev_prefetch_short));
 seq_printf(seq, "prefetch_degraded %lld\n",
            atomic64_read(&sbi->ev_prefetch_degraded));
 seq_printf(seq, "prefetch_aborted %lld\n",
            atomic64_read(&sbi->ev_prefetch_aborted));
 seq_printf(seq, "prefetch_dirs %lld\n", atomic64_read(&sbi->ev_prefetch_dirs));
 seq_printf(seq, "prefetch_entries %lld\n",
            atomic64_read(&sbi->ev_prefetch_entries));
 seq_printf(seq, "prefetch_pages %lld\n", atomic64_read(&sbi->ev_prefetch_pages));
 seq_printf(seq, "prefetch_skipped %lld\n",
            atomic64_read(&sbi->ev_prefetch_skipped));
 seq_printf(seq, "getattr_rpc %lld\n", atomic64_read(&sbi->ev_getattr_rpc));
 seq_printf(seq, "getattr_local_ns %lld\n",
            atomic64_read(&sbi->ev_getattr_local_ns));
 seq_printf(seq, "getattr_rpc_ns %lld\n",
            atomic64_read(&sbi->ev_getattr_rpc_ns));
 seq_printf(seq, "mem_cap %llu\n", sbi->cache_bytes);
 seq_printf(seq, "mem_page_budget %llu\n", sbi->page_cache_bytes);
 seq_printf(seq, "mem_used %lld\n", atomic64_read(&sbi->budget->used));
 seq_printf(seq, "mem_peak %lld\n", atomic64_read(&sbi->ev_mem_peak));
 seq_printf(seq, "claim_exclusive %u\n", sbi->claim_exclusive ? 1U : 0U);
 seq_printf(seq, "claim_done %u\n", sbi->claim_done ? 1U : 0U);
 seq_printf(seq, "coherence_shared %u\n",
            READ_ONCE(sbi->coherence_shared) ? 1U : 0U);
 seq_printf(seq, "coherence_epoch %llu\n",
            (unsigned long long)READ_ONCE(sbi->coherence_epoch));
 seq_printf(seq, "coherence_flushed_epoch %llu\n",
            (unsigned long long)READ_ONCE(sbi->coherence_flushed_epoch));
 seq_printf(seq, "coherence_recalls %lld\n",
            atomic64_read(&sbi->ev_coherence_recalls));
 seq_printf(seq, "coherence_inval %lld\n",
            atomic64_read(&sbi->ev_coherence_inval));
 seq_printf(seq, "coherence_inval_ino %lld\n",
            atomic64_read(&sbi->ev_coherence_inval_ino));
 seq_printf(seq, "coherence_inval_all %lld\n",
            atomic64_read(&sbi->ev_coherence_inval_all));
 seq_printf(seq, "coherence_release_flush %lld\n",
            atomic64_read(&sbi->ev_coherence_release_flush));
 seq_printf(seq, "local_meta %u\n", sbi->local_meta_opt ? 1U : 0U);
 seq_printf(seq, "pool_cap %llu\n", READ_ONCE(dtfs_pool.cap));
 seq_printf(seq, "pool_used %lld\n", atomic64_read(&dtfs_pool.used));
 seq_printf(seq, "pool_peak %lld\n", atomic64_read(&dtfs_pool.peak));
 seq_printf(seq, "pool_mounts %u\n", READ_ONCE(dtfs_pool.mount_count));
 seq_printf(seq, "dedup_budget %llu\n", sbi->dedup_budget);
 seq_printf(seq, "epoch_moves %lld\n", atomic64_read(&sbi->ev_epoch_moves));
 seq_printf(seq, "epoch_sweeps %lld\n", atomic64_read(&sbi->ev_epoch_sweeps));
 seq_printf(seq, "epoch_sweep_collapsed %lld\n", atomic64_read(&sbi->ev_epoch_sweep_collapsed));
 seq_printf(seq, "epoch_sweep_retries %lld\n", atomic64_read(&sbi->ev_epoch_sweep_retries));
 seq_printf(seq, "epoch_sweep_giveup %lld\n", atomic64_read(&sbi->ev_epoch_sweep_giveup));
 seq_printf(seq, "epoch_page_inval %lld\n", atomic64_read(&sbi->ev_epoch_page_inval));
 seq_printf(seq, "cache_epoch_purged %lld\n", atomic64_read(&sbi->ev_cache_epoch_purged));
 seq_printf(seq, "epoch_inval_budget %lld\n", atomic64_read(&sbi->ev_epoch_inval_budget));
 seq_printf(seq, "epoch_inval_deferred %lld\n", atomic64_read(&sbi->ev_epoch_inval_deferred));
 seq_printf(seq, "wb_epoch_stale %lld\n", atomic64_read(&sbi->ev_wb_epoch_stale));
 seq_printf(seq, "dedup_ident_mismatch %lld\n", atomic64_read(&sbi->ev_dedup_ident_mismatch));
 seq_printf(seq, "dedup_cap %llu\n", READ_ONCE(dtfs_pool.dedup_cap));
 seq_printf(seq, "dedup_used %llu\n", READ_ONCE(dtfs_pool.dedup_used));
 seq_printf(seq, "dedup_shared_pool %lld\n", atomic64_read(&dtfs_pool.dedup_shared_hits));
 seq_printf(seq, "rcache_budget %llu\n", sbi->rcache_budget);
 seq_printf(seq, "rcache_cap %llu\n", READ_ONCE(dtfs_pool.rcache_cap));
 seq_printf(seq, "rcache_used %llu\n", READ_ONCE(dtfs_pool.rcache_used));
 seq_printf(seq, "rcache_hits %lld\n", atomic64_read(&sbi->ev_rcache_hits));
 seq_printf(seq, "rcache_shared %lld\n", atomic64_read(&sbi->ev_rcache_shared));
 seq_printf(seq, "rcache_fill %lld\n", atomic64_read(&sbi->ev_rcache_fill));
 seq_printf(seq, "cache_disk_enabled %u\n", sbi->cache_disk.enabled ? 1U : 0U);
 seq_printf(seq, "cache_disk_running %u\n",
            READ_ONCE(dtfs_pool.disk.running) ? 1U : 0U);
 seq_printf(seq, "cache_disk_capacity_bytes %llu\n",
            READ_ONCE(dtfs_pool.disk.capacity));
 seq_printf(seq, "cache_disk_used_bytes %llu\n",
            READ_ONCE(dtfs_pool.disk.used));
 seq_printf(seq, "cache_disk_entries %lld\n",
            atomic64_read(&dtfs_pool.disk.entries));
 seq_printf(seq, "cache_disk_hits %lld\n", atomic64_read(&dtfs_pool.disk.hits));
 seq_printf(seq, "cache_disk_misses %lld\n",
            atomic64_read(&dtfs_pool.disk.misses));
 seq_printf(seq, "cache_disk_fills %lld\n",
            atomic64_read(&dtfs_pool.disk.fills));
 seq_printf(seq, "cache_disk_evictions %lld\n",
            atomic64_read(&dtfs_pool.disk.evictions));
 seq_printf(seq, "cache_disk_bypassed_full %lld\n",
            atomic64_read(&dtfs_pool.disk.bypassed_full));
 seq_printf(seq, "cache_disk_bypassed_error %lld\n",
            atomic64_read(&dtfs_pool.disk.bypassed_error));
 seq_printf(seq, "cache_disk_corrupt %lld\n",
            atomic64_read(&dtfs_pool.disk.corrupt));
 seq_printf(seq, "cache_disk_direct_bypass %lld\n",
            atomic64_read(&dtfs_pool.disk.direct_bypassed));
 seq_printf(seq, "cache_disk_fill_errors %lld\n",
            atomic64_read(&dtfs_pool.disk.fill_errors));
 seq_printf(seq, "cache_disk_fill_dropped %lld\n",
            atomic64_read(&dtfs_pool.disk.fill_dropped));
 seq_printf(seq, "cache_disk_read_timeouts %lld\n",
            atomic64_read(&dtfs_pool.disk.read_timeouts));
 seq_printf(seq, "cache_disk_gate_bypass %lld\n",
            atomic64_read(&dtfs_pool.disk.gate_bypass));
 seq_printf(seq, "cache_disk_gate_recovered %lld\n",
            atomic64_read(&dtfs_pool.disk.gate_recovered));
 seq_printf(seq, "cache_disk_orphaned %lld\n",
            atomic64_read(&dtfs_pool.disk.orphaned));
 /* G11 W2 dirty staging (isolated writeback).  The names frozen with the
  * A04 gate driver aliases: staged_bytes (spill_now), spill_bytes
  * (spill_total), spill_read_bytes, spill_batches/spilled_batches and
  * spill_failures; the cache_disk_dirty_* keys carry the details. */
 seq_printf(seq, "staged_bytes %llu\n", READ_ONCE(sbi->stage.used));
 seq_printf(seq, "spill_bytes %lld\n",
            atomic64_read(&sbi->stage.spill_bytes));
 seq_printf(seq, "spill_read_bytes %lld\n",
            atomic64_read(&sbi->stage.drain_read_bytes));
 seq_printf(seq, "spill_batches %lld\n",
            atomic64_read(&sbi->stage.batches));
 seq_printf(seq, "spilled_batches %lld\n",
            atomic64_read(&sbi->stage.batches));
 seq_printf(seq, "spill_failures %lld\n",
            atomic64_read(&sbi->stage.failures));
 seq_printf(seq, "cache_disk_dirty_enabled %u\n",
            READ_ONCE(sbi->stage.started) ? 1U : 0U);
 seq_printf(seq, "cache_disk_dirty_bytes %llu\n",
            READ_ONCE(sbi->stage.started) ? READ_ONCE(sbi->stage.capacity) : 0ULL);
 seq_printf(seq, "cache_disk_dirty_used_bytes %llu\n",
            READ_ONCE(sbi->stage.used));
 seq_printf(seq, "cache_disk_dirty_mem_bytes %llu\n",
            READ_ONCE(sbi->stage.mem_used));
 seq_printf(seq, "cache_disk_dirty_drained_bytes %lld\n",
            atomic64_read(&sbi->stage.drain_bytes));
 seq_printf(seq, "cache_disk_dirty_cancelled_bytes %lld\n",
            atomic64_read(&sbi->stage.cancelled_bytes));
 seq_printf(seq, "cache_disk_dirty_discarded_bytes %lld\n",
            atomic64_read(&sbi->stage.discarded_bytes));
 seq_printf(seq, "cache_disk_dirty_epoch_drops %lld\n",
            atomic64_read(&sbi->stage.epoch_drops));
 seq_printf(seq, "cache_disk_dirty_persist_errors %lld\n",
            atomic64_read(&sbi->stage.persist_errors));
 seq_printf(seq, "cache_disk_dirty_full_bypass %lld\n",
            atomic64_read(&sbi->stage.full_bypass));
 seq_printf(seq, "cache_disk_dirty_fifo %d\n",
            atomic_read(&sbi->stage.fifo_count));
 seq_printf(seq, "cache_disk_dirty_inflight %d\n",
            atomic_read(&sbi->stage.inflight));
 seq_printf(seq, "staged_reads %lld\n",
            atomic64_read(&sbi->stage.reads));
 seq_printf(seq, "staged_read_bytes %lld\n",
            atomic64_read(&sbi->stage.read_bytes));
 seq_printf(seq, "staged_order_defers %lld\n",
            atomic64_read(&sbi->stage.order_defers));
 seq_printf(seq, "stage_send_stalls %lld\n",
            atomic64_read(&sbi->stage.demote_events));
 seq_printf(seq, "cache_disk_dirty_demote_admit_events %lld\n",
            atomic64_read(&sbi->stage.demote_admit_events));
 seq_printf(seq, "cache_disk_dirty_demoted_bytes %lld\n",
            atomic64_read(&sbi->stage.demote_bytes));
 seq_printf(seq, "stage_reservation_leftovers %lld\n",
            atomic64_read(&sbi->stage.reservation_leftovers));
 seq_printf(seq, "cache_disk_dirty_demote_active %u\n",
            dtfs_stage_demote_armed(sbi) ? 1U : 0U);
 seq_printf(seq, "cache_disk_dirty_persist_stalled %u\n",
            dtfs_stage_persist_stalled_raw(sbi) ? 1U : 0U);
 seq_printf(seq, "cache_disk_dirty_persist_stalls %lld\n",
            atomic64_read(&sbi->stage.persist_stalls));
 seq_printf(seq, "write_stall_busy %lld\n",
            atomic64_read(&sbi->ev_write_stall_busy));
 /* write_begin is already exported above as the per-CPU hot counter
  * (hot_write_begin); ev_write_begin is the same call count, so do not
  * print a second key with the same name. */
 seq_printf(seq, "write_begin_slow %lld\n",
            atomic64_read(&sbi->ev_write_slow));
 seq_printf(seq, "write_admit_ns %lld\n",
            atomic64_read(&sbi->ev_write_admit_ns));
 seq_printf(seq, "write_budget_ns %lld\n",
            atomic64_read(&sbi->ev_write_budget_ns));
 seq_printf(seq, "slot_wait_ns %lld\n",
            atomic64_read(&sbi->ev_slot_wait_ns));
 seq_printf(seq, "slot_wait_ns_max %lld\n",
            atomic64_read(&sbi->ev_slot_wait_ns_max));
 seq_printf(seq, "slot_hold_ns_max %lld\n",
            atomic64_read(&sbi->ev_slot_hold_ns_max));
 {
  unsigned int sinuse, sest;
  unsigned long soldest;

  dtfs_slot_diag(sbi, &sinuse, &soldest, &sest);
  seq_printf(seq, "slot_inuse %u\n", sinuse);
  seq_printf(seq, "slot_oldest_held_ms %lu\n", soldest);
  seq_printf(seq, "active_slots %u\n", READ_ONCE(sbi->ctrl_pool.active_slots));
  seq_printf(seq, "established_conns %u\n", sest);
  seq_printf(seq, "slot_scale_ups %lld\n",
             atomic64_read(&sbi->ev_slot_scale_ups));
  seq_printf(seq, "slot_scale_rollbacks %lld\n",
             atomic64_read(&sbi->ev_slot_scale_rollbacks));
  seq_printf(seq, "slot_scale_downs %lld\n",
             atomic64_read(&sbi->ev_slot_scale_downs));
  seq_printf(seq, "ctrl_preemptions %lld\n",
             atomic64_read(&sbi->ev_ctrl_preemptions));
  seq_printf(seq, "bulk_slots_inuse %u\n",
             READ_ONCE(sbi->ctrl_pool.bulk_permits_inuse));
  seq_printf(seq, "ctrl_slot_reserves %lld\n",
             atomic64_read(&sbi->ev_ctrl_slot_reserves));
  seq_printf(seq, "data_channel %u\n", sbi->has_data_channel ? 1U : 0U);
  seq_printf(seq, "data_caps 0x%x\n", READ_ONCE(sbi->data_caps));
  if (sbi->data_slots) {
   unsigned int dinuse, dest;
   unsigned long doldest;

   dtfs_slot_diag_pool(sbi->data_slots, &dinuse, &doldest, &dest);
   seq_printf(seq, "data_slot_inuse %u\n", dinuse);
   seq_printf(seq, "data_active_slots %u\n",
              READ_ONCE(sbi->data_slots->active_slots));
   seq_printf(seq, "data_established_conns %u\n", dest);
  }
 }
 seq_printf(seq, "wb_rpc_count %lld\n",
            atomic64_read(&sbi->ev_wb_rpc_count));
 seq_printf(seq, "wb_rpc_ns %lld\n", atomic64_read(&sbi->ev_wb_rpc_ns));
 seq_printf(seq, "wb_rpc_ns_max %lld\n",
            atomic64_read(&sbi->ev_wb_rpc_ns_max));
 seq_printf(seq, "wb_active_max %lld\n",
            atomic64_read(&sbi->ev_wb_active_max));
 seq_printf(seq, "wb_queued_max %lld\n",
            atomic64_read(&sbi->ev_wb_queued_max));
 seq_printf(seq, "cache_disk_dirty_jobs %d\n",
            atomic_read(&sbi->stage.jobs));
 seq_printf(seq, "cache_disk_dirty_drain_running %d\n",
            atomic_read(&sbi->stage.drain_running));
 seq_printf(seq, "cache_disk_dirty_drain_retry_ms %u\n",
            jiffies_to_msecs(time_after(READ_ONCE(sbi->stage.drain_retry_at),
                                        jiffies) ?
                             READ_ONCE(sbi->stage.drain_retry_at) - jiffies : 0));
 seq_printf(seq, "stage_gapped_frames %lld\n",
            atomic64_read(&sbi->stage.gapped_frames));
 seq_printf(seq, "dedup_checks %lld\n", atomic64_read(&sbi->ev_dedup_checks));
 seq_printf(seq, "dedup_elided %lld\n", atomic64_read(&sbi->ev_dedup_elided));
 seq_printf(seq, "dedup_bytes_elided %lld\n", atomic64_read(&sbi->ev_dedup_bytes));
 seq_printf(seq, "dedup_shared %lld\n", atomic64_read(&sbi->ev_dedup_shared));
 seq_printf(seq, "dedup_created %lld\n", atomic64_read(&sbi->ev_dedup_created));
 seq_printf(seq, "dedup_evicted %lld\n", atomic64_read(&sbi->ev_dedup_evicted));
 /* A11 NETWORK_RE wire-byte census: every byte handed to (tx) or taken
  * from (rx) the transport on this mount, header bytes included. */
 seq_printf(seq, "rpc_tx_bytes %lld\n", atomic64_read(&sbi->rpc_tx_bytes));
 seq_printf(seq, "rpc_rx_bytes %lld\n", atomic64_read(&sbi->rpc_rx_bytes));
 seq_printf(seq, "wb_terminal_errors %lld\n", atomic64_read(&sbi->ev_wb_terminal_errors));
 seq_printf(seq, "quota_denied %lld\n", atomic64_read(&sbi->ev_quota_denied));
 seq_printf(seq, "open_files_denied %lld\n", atomic64_read(&sbi->ev_open_files_denied));
 seq_printf(seq, "dirty_hard_denied %lld\n", atomic64_read(&sbi->ev_dirty_hard_denied));
 seq_printf(seq, "inflight_denied %lld\n", atomic64_read(&sbi->ev_inflight_denied));
 seq_printf(seq, "qos_throttled %lld\n", atomic64_read(&sbi->ev_qos_throttled));
 seq_printf(seq, "acl_denied %lld\n", atomic64_read(&sbi->ev_acl_denied));
 seq_printf(seq, "acl_audited %lld\n", atomic64_read(&sbi->ev_acl_audited));
 seq_printf(seq, "meta_trim_pruned %lld\n", atomic64_read(&sbi->ev_meta_trim_pruned));
 seq_printf(seq, "write_gen_wraps %lld\n", atomic64_read(&sbi->ev_write_gen_wraps));
 seq_printf(seq, "cached_dentries %lld\n", atomic64_read(&sbi->cached_dentries));
 seq_printf(seq, "open_files_live %d\n", atomic_read(&sbi->open_files_live));
 for (op = 0; op < DTFS_RPC_OP_MAX; op++) {
  s64 count = atomic64_read(&sbi->rpc_ops[op]);
  if (count)
   seq_printf(seq, "rpc_op_%u %lld\n", op, count);
 }
 mutex_unlock(&dtfs_mounts_lock);
 return 0;
}
static int dtfs_stats_open(struct inode *inode, struct file *file)
{
 return single_open(file, dtfs_stats_show, NULL);
}
static const struct file_operations dtfs_stats_fops = {
 .open = dtfs_stats_open,
 .read = seq_read,
 .llseek = seq_lseek,
 .release = single_release,
};
static const struct proc_ops dtfs_stats_proc_ops = {
 .proc_open = dtfs_stats_open,
 .proc_read = seq_read,
 .proc_lseek = seq_lseek,
 .proc_release = single_release,
};
/* ---------------- volatile snapshot administration (SNAPSHOT(45)) ----------------
 * The kernel server keeps snapshots in memory (prd/kernel-snapshot.md): they
 * are created from a mount path, listed and deleted by name, and cloned back
 * into the live namespace.  This proc file is the node-side administration
 * surface for the pure kernel stack (the Rust `dtfs snapshot` CLI speaks the
 * control plane, not DTF1).  Commands, one per line:
 *   create <name> <mount path>
 *   delete <name>
 *   clone  <name> <mount target path>     (target must not exist)
 * Reading the file lists the live registry (LIST(45) paginated to the end).
 * Requires the DTFS_CAP_SNAPSHOT grant; without it every command fails with
 * EOPNOTSUPP and no frame is sent. */
#define DTFS_SNAP_ADMIN_MAX 4096

/* Find the mount owning this proc file and pin the superblock with an
 * s_active reference so an umount cannot free the sbi under the RPC.  The
 * caller releases it with deactivate_super(). */
static struct super_block *dtfs_snap_sb_get(const struct file *file)
{
 const char *name = NULL;
 struct dtfs_sb *sbi, *found = NULL;
 u64 id = 0;

 if (file->f_path.dentry && file->f_path.dentry->d_parent)
  name = file->f_path.dentry->d_parent->d_name.name;
 if (!name || strncmp(name, "dtfs-", 5) || kstrtou64(name + 5, 10, &id))
  return NULL;
 mutex_lock(&dtfs_mounts_lock);
 list_for_each_entry(sbi, &dtfs_mounts, mount_node) {
  if (sbi->mount_id == id) {
   found = sbi;
   break;
  }
 }
 if (found && !atomic_inc_not_zero(&found->sb->s_active))
  found = NULL;
 mutex_unlock(&dtfs_mounts_lock);
 return found ? found->sb : NULL;
}

static int dtfs_snap_call(struct super_block *sb, u32 action, u64 ino,
                          u64 offset, u64 size, const void *payload,
                          size_t plen, void *reply, size_t capacity,
                          size_t *rlen)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);

 if (!sbi->caps_done || !(sbi->caps_granted & DTFS_CAP_SNAPSHOT))
  return -EOPNOTSUPP;
 return dtfs_rpc(sb, DTFS_SNAPSHOT, ino, 0, offset, size, action,
                 payload, plen, reply, capacity, rlen);
}

/* Resolve an existing path inside this mount to its server inode number. */
static int dtfs_snap_path_ino(struct super_block *sb, const char *path, u64 *ino)
{
 struct path p;
 int ret;

 ret = kern_path(path, LOOKUP_FOLLOW, &p);
 if (ret)
  return ret;
 if (p.dentry->d_sb != sb || !d_inode(p.dentry))
  ret = -EXDEV;
 else
  *ino = d_inode(p.dentry)->i_ino;
 path_put(&p);
 return ret;
}

/* Resolve the parent of a not-yet-existing target; *leaf points into `path`
 * (last component, NUL terminated by the caller's buffer). */
static int dtfs_snap_path_parent(struct super_block *sb, char *path,
                                 u64 *ino, char **leaf)
{
 struct path p;
 char *slash, *parent;
 size_t plen;
 int ret;

 slash = strrchr(path, '/');
 if (!slash || !slash[1] || strlen(slash + 1) > DTFS_SNAP_NAME_MAX)
  return -EINVAL;
 *leaf = slash + 1;
 if (!strcmp(*leaf, ".") || !strcmp(*leaf, ".."))
  return -EINVAL;
 plen = slash - path;
 parent = kmalloc(plen ? plen + 1 : 2, GFP_KERNEL);
 if (!parent)
  return -ENOMEM;
 if (!plen) {
  parent[0] = '/';
  parent[1] = 0;
 } else {
  memcpy(parent, path, plen);
  parent[plen] = 0;
 }
 ret = kern_path(parent, LOOKUP_FOLLOW, &p);
 kfree(parent);
 if (ret)
  return ret;
 if (p.dentry->d_sb != sb || !d_inode(p.dentry))
  ret = -EXDEV;
 else
  *ino = d_inode(p.dentry)->i_ino;
 path_put(&p);
 return ret;
}

static int dtfs_snap_do_create(struct super_block *sb, const char *name,
                               const char *path)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct dtfs_snap_create_reply rep;
 size_t nlen = strlen(name), rlen = 0;
 u64 ino;
 int ret;

 if (!nlen || nlen > DTFS_SNAP_NAME_MAX)
  return -EINVAL;
 ret = dtfs_snap_path_ino(sb, path, &ino);
 if (ret)
  return ret;
 /* Flush dirty pages before journal + data-plane barrier so the server
  * snapshot captures every client-acknowledged write. */
 if (sbi->has_data_channel) {
  dtfs_stage_barrier_begin(sbi);
  ret = dtfs_stage_drain_all(sbi);
  if (!ret)
   ret = dtfs_flush_sb_inodes(sb);
  if (!ret)
   ret = dtfs_flush_dirty(sb, true);
  dtfs_stage_barrier_end(sbi);
  if (ret)
   return ret;
  if (sbi->wb_wq)
   flush_workqueue(sbi->wb_wq);
 }
 /* The capture copies the *server's* view: apply every local-first
  * namespace/data record the client already made visible, or the snapshot
  * silently misses them. */
 ret = dtfs_journal_sync(sbi);
 if (ret)
  return ret;
 if (sbi->has_data_channel) {
  ret = dtfs_data_barrier(sbi, 0, DTFS_BARRIER_FLUSH, 0);
  if (ret)
   return ret;
 }
 ret = dtfs_snap_call(sb, DTFS_SNAP_CREATE, ino, 0, 0, name, nlen,
                      &rep, sizeof(rep), &rlen);
 if (ret)
  return ret;
 return rlen == sizeof(rep) ? 0 : -EPROTO;
}

static int dtfs_snap_do_delete(struct super_block *sb, const char *name)
{
 struct dtfs_snap_delete_reply rep;
 size_t nlen = strlen(name), rlen = 0;
 int ret;

 if (!nlen || nlen > DTFS_SNAP_NAME_MAX)
  return -EINVAL;
 ret = dtfs_snap_call(sb, DTFS_SNAP_DELETE, 0, 0, 0, name, nlen,
                      &rep, sizeof(rep), &rlen);
 if (ret)
  return ret;
 return rlen == sizeof(rep) ? 0 : -EPROTO;
}

/* An entry created by SNAP_CLONE sits behind the client's back: fold it into
 * the local-first directory snapshot (when one is already built, lookups are
 * answered from it and never reach the server) and drop the child dentry so
 * a cached negative lookup stops answering ENOENT.  `parent` is the target's
 * parent path; `leaf` points into the caller's target buffer. */
static void dtfs_snap_publish_entry(struct super_block *sb, const char *parent,
                                    const char *leaf, u32 tlen,
                                    const struct dtfs_stat *stat)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct qstr q = QSTR_INIT(leaf, tlen);
 bool is_dir = be32_to_cpu(stat->kind) == 2;
 struct path p;
 struct dentry *child;

 if (kern_path(parent, LOOKUP_FOLLOW, &p))
  return;
 {
  struct inode *dir = d_inode(p.dentry);

  if (dir && dir->i_sb == sb) {
   if (dtfs_journal_ok(sbi)) {
    /* Only the local-first lookup snapshot needs the new entry. */
    struct dtfs_inode *di = DTFS_I(dir);

    mutex_lock(&di->dir_snap_lock);
    if (READ_ONCE(di->dir_snapped) &&
        !dtfs_dir_find_locked(di, leaf, tlen))
     dtfs_dir_add_locked(sbi, di, leaf, tlen, be64_to_cpu(stat->ino),
                         stat);
    mutex_unlock(&di->dir_snap_lock);
   }
   /* Parent link/timestamp accounting applies in EVERY mount mode, exactly
    * like dtfs_remove()/create: skipping it outside local-first left the
    * cached parent nlink stale, and in fastpath mode the later rmdir of the
    * clone underflows it (drop_nlink WARN).  L4: run it under the
    * directory's i_rwsem -- every VFS entry point that updates this
    * inode's nlink (create/unlink/rename/rmdir) holds it, and i_nlink++
    * is not a single RMW instruction on the arm64 targets, so an
    * unsynchronized increment can be lost. */
   inode_lock(dir);
   if (dtfs_local_dir_fastpath(sbi))
    dtfs_touch_dir_local(dir, is_dir, false);
   else
    dtfs_refresh(dir);
   inode_unlock(dir);
  }
 }
 child = d_lookup(p.dentry, &q);
 if (child) {
  d_invalidate(child);
  dput(child);
 }
 path_put(&p);
}

static int dtfs_snap_do_clone(struct super_block *sb, const char *name,
                              char *target)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct dtfs_stat stat;
 struct dtfs_snap_clone_request hdr;
 size_t nlen = strlen(name), rlen = 0;
 char *leaf, *parent;
 size_t plen;
 u32 tlen;
 u64 dst_ino;
 int ret;

 if (!nlen || nlen > DTFS_SNAP_NAME_MAX)
  return -EINVAL;
 ret = dtfs_snap_path_parent(sb, target, &dst_ino, &leaf);
 if (ret)
  return ret;
 tlen = strlen(leaf);
 if (!tlen || tlen > DTFS_SNAP_NAME_MAX || nlen + tlen + sizeof(hdr) > DTFS_MAX_PAYLOAD)
  return -EINVAL;
 /* Rebuild the parent path before the payload uses `target`; `leaf` keeps
  * pointing into it. */
 plen = (size_t)(leaf - target);
 if (plen && target[plen - 1] == '/')
  plen--;
 parent = kmalloc(plen ? plen + 1 : 2, GFP_KERNEL);
 if (!parent)
  return -ENOMEM;
 if (!plen) {
  parent[0] = '/';
  parent[1] = 0;
 } else {
  memcpy(parent, target, plen);
  parent[plen] = 0;
 }
 {
  /* Payload: fixed header, snapshot name, target entry name. */
  u8 *payload = kmalloc(sizeof(hdr) + nlen + tlen, GFP_KERNEL);

  if (!payload) {
   kfree(parent);
   return -ENOMEM;
  }
  hdr.snap_name_len = cpu_to_be32(nlen);
  hdr.target_len = cpu_to_be32(tlen);
  hdr.reserved = 0;
  memcpy(payload, &hdr, sizeof(hdr));
  memcpy(payload + sizeof(hdr), name, nlen);
  memcpy(payload + sizeof(hdr) + nlen, leaf, tlen);
  /* Same barrier as snapshot create: the server judges the destination
   * parent/target against ITS view, so every local-first namespace record
   * the client already made visible (the parent itself, a colliding name)
   * must be applied first, or the clone lands in a stale namespace. */
  ret = dtfs_journal_sync(DTFS_SB(sb));
  if (!ret)
   ret = dtfs_snap_call(sb, DTFS_SNAP_CLONE, dst_ino, 0, 0, payload,
                        sizeof(hdr) + nlen + tlen, &stat, sizeof(stat),
                        &rlen);
  if (ret == -ETIMEDOUT) {
   /* M13: the server has no cancellation and commits the clone under
    * ns_lock, so a client deadline expiry does NOT mean the entry is
    * absent -- skipping the publish here left an invisible entry (stale
    * dir snapshot, EEXIST retries, a permanently low parent nlink).
    * Retry once to make the outcome definite: an uncommitted clone is
    * simply performed by the retry, a committed one answers -EEXIST and
    * the child stat is recovered by name. */
   atomic64_inc(&sbi->ev_snap_clone_retry);
   rlen = 0;
   ret = dtfs_snap_call(sb, DTFS_SNAP_CLONE, dst_ino, 0, 0, payload,
                        sizeof(hdr) + nlen + tlen, &stat, sizeof(stat),
                        &rlen);
   if (ret == -EEXIST) {
    size_t slen = 0;

    ret = dtfs_rpc(sbi->sb, DTFS_LOOKUP, dst_ino, 0, 0, 0, 0, leaf, tlen,
                   &stat, sizeof(stat), &slen);
    if (!ret && slen != sizeof(stat))
     ret = -EPROTO;
    else if (!ret) {
     rlen = slen;
     atomic64_inc(&sbi->ev_snap_clone_recover);
    }
   }
  }
  kfree(payload);
 }
 if (!ret && rlen != sizeof(stat))
  ret = -EPROTO;
 if (!ret)
  dtfs_snap_publish_entry(sb, parent, leaf, tlen, &stat);
 kfree(parent);
 return ret;
}

static int dtfs_snap_exec(struct super_block *sb, char *line)
{
 char *cmd, *name, *path = NULL, *cursor;

 cmd = strsep(&line, " \t");
 if (!cmd || !*cmd)
  return 0;
 name = strsep(&line, " \t");
 if (!name || !*name)
  return -EINVAL;
 while (line && (*line == ' ' || *line == '\t'))
  line++;
 if (line && *line) {
  path = line;
  cursor = path + strlen(path);
  while (cursor > path && (cursor[-1] == ' ' || cursor[-1] == '\t'))
   *--cursor = 0;
 }
 if (!strcmp(cmd, "delete")) {
  if (path && *path)
   return -EINVAL;
  return dtfs_snap_do_delete(sb, name);
 }
 if (!path || !*path)
  return -EINVAL;
 if (!strcmp(cmd, "create"))
  return dtfs_snap_do_create(sb, name, path);
 if (!strcmp(cmd, "clone"))
  return dtfs_snap_do_clone(sb, name, path);
 return -EINVAL;
}

static ssize_t dtfs_snap_proc_write(struct file *file, const char __user *ubuf,
                                    size_t count, loff_t *ppos)
{
 struct super_block *sb;
 char *buf, *line, *next;
 int ret = 0;

 if (!count)
  return -EINVAL;
 if (count > DTFS_SNAP_ADMIN_MAX)
  return -E2BIG;
 buf = kvmalloc(count + 1, GFP_KERNEL);
 if (!buf)
  return -ENOMEM;
 if (copy_from_user(buf, ubuf, count)) {
  kvfree(buf);
  return -EFAULT;
 }
 buf[count] = 0;
 sb = dtfs_snap_sb_get(file);
 if (!sb) {
  kvfree(buf);
  return -ENODEV;
 }
 for (line = buf; line && *line && !ret; line = next) {
  next = strchr(line, '\n');
  if (next)
   *next++ = 0;
  ret = dtfs_snap_exec(sb, line);
 }
 kvfree(buf);
 deactivate_super(sb);
 return ret ? ret : count;
}

static int dtfs_snap_proc_show(struct seq_file *seq, void *unused)
{
 struct super_block *sb = dtfs_snap_sb_get(seq->file);
 u8 *reply;
 u64 cursor = 0;
 int ret = 0;
 unsigned int pages;

 if (!sb) {
  seq_puts(seq, "unmounted 1\n");
  return 0;
 }
 if (!(DTFS_SB(sb)->caps_done &&
       (DTFS_SB(sb)->caps_granted & DTFS_CAP_SNAPSHOT))) {
  seq_puts(seq, "capability_absent 1\n");
  deactivate_super(sb);
  return 0;
 }
 reply = kvzalloc(DTFS_MAX_PAYLOAD, GFP_KERNEL);
 if (!reply) {
  deactivate_super(sb);
  return -ENOMEM;
 }
 for (pages = 0; pages < 1024; pages++) {
  struct dtfs_snap_list_header hdr;
  u32 n, flags, i, at;
  size_t rlen = 0;

  ret = dtfs_snap_call(sb, DTFS_SNAP_LIST, 0, cursor,
                       DTFS_SNAP_LIST_MAX, NULL, 0, reply,
                       DTFS_MAX_PAYLOAD, &rlen);
  if (ret)
   break;
  if (rlen < sizeof(hdr)) {
   ret = -EPROTO;
   break;
  }
  memcpy(&hdr, reply, sizeof(hdr));
  n = be32_to_cpu(hdr.count);
  flags = be32_to_cpu(hdr.flags);
  at = sizeof(hdr);
  for (i = 0; i < n; i++) {
   struct dtfs_snap_entry e;
   u32 nlen;

   if (at + sizeof(e) > rlen) {
    ret = -EPROTO;
    break;
   }
   memcpy(&e, reply + at, sizeof(e));
   at += sizeof(e);
   nlen = be32_to_cpu(e.name_len);
   if (at + nlen > rlen) {
    ret = -EPROTO;
    break;
   }
   seq_printf(seq, "snapshot %.*s root %llu created_ns %llu uid %u seq %llu\n",
              (int)nlen, reply + at,
              be64_to_cpu(e.root_ino), be64_to_cpu(e.created_ns),
              be32_to_cpu(e.uid), be64_to_cpu(e.seq));
   cursor = be64_to_cpu(e.seq);
   at += nlen;
  }
  if (ret || !(flags & DTFS_SNAP_LIST_MORE) || !n)
   break;
 }
 kvfree(reply);
 if (ret)
  seq_printf(seq, "error %d\n", ret);
 deactivate_super(sb);
 return 0;
}

static int dtfs_snap_proc_open(struct inode *inode, struct file *file)
{
 return single_open(file, dtfs_snap_proc_show, NULL);
}

static const struct proc_ops dtfs_snap_proc_ops = {
 .proc_open = dtfs_snap_proc_open,
 .proc_read = seq_read,
 .proc_write = dtfs_snap_proc_write,
 .proc_lseek = seq_lseek,
 .proc_release = single_release,
};
/* ---------------- v0.3 cross-client coherence (/proc/dtfs-<id>/coherence) ----------------
 * Sub-second recall & targeted/bulk cache invalidation surface driven by
 * dtfs-clientd (or operators), keeping DTFS_HEARTBEAT(27) 100% empty-reply
 * wire-compatible (design §5.2/§8.2 P0-2).
 *
 * Read format:
 *   mode=<single_writer|shared>
 *   coherence_epoch=<u64>
 *   flushed_epoch=<u64>
 *   exclusive=<0|1>
 *
 * Write commands (one per line):
 *   recall <epoch>               switch to shared, flush dirty pages/journal/barrier, sweep dcache
 *   mode shared                  switch to shared coherence mode
 *   mode single_writer <epoch>   re-promote to single_writer (exclusive claims only)
 *   inval_ino <ino>              best-effort invalidate cached pages/snapshot for inode
 *   inval_all                    bump coherence_epoch and schedule clean cache sweep */
#define DTFS_COHERENCE_ADMIN_MAX 4096

static char *dtfs_coherence_next_tok(char **p)
{
 char *s = *p;
 char *tok;

 if (!s)
  return NULL;
 while (*s == ' ' || *s == '\t' || *s == '\r')
  s++;
 if (!*s) {
  *p = NULL;
  return NULL;
 }
 tok = s;
 while (*s && *s != ' ' && *s != '\t' && *s != '\r')
  s++;
 if (*s) {
  *s++ = '\0';
  *p = s;
 } else {
  *p = NULL;
 }
 return tok;
}

/* Bounded clean-cache invalidation sweep scheduled by `inval_all`.  Never
 * discards locally dirty or writeback pages, and visits each inode at most
 * once per coherence_inval_seq generation (guaranteed termination). */
static void dtfs_coherence_inval_work_fn(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(work, struct dtfs_sb, coherence_inval_work);
 struct super_block *sb = sbi->sb;
 struct inode *batch[64];
 struct inode *inode;
 unsigned long deadline;
 unsigned long cursor;
 u64 target;
 unsigned int count, i;
 bool hit_deadline = false;
 bool reached_end = false;

 if (!sb || READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return;
 target = atomic64_read(&sbi->coherence_inval_seq);
 deadline = jiffies + msecs_to_jiffies(5000);
 cursor = READ_ONCE(sbi->coherence_inval_cursor);
 /* v0.3: O(batch) cursor walk over mount-private live_inodes xarray under RCU
  * with cond_resched() every 64 inodes (zero s_inode_list_lock O(N^2) stalls). */
 for (;;) {
  reached_end = true;
  count = 0;
  rcu_read_lock();
  xa_for_each_start(&sbi->live_inodes, cursor, inode, cursor) {
   struct dtfs_inode *di;

   if (count == ARRAY_SIZE(batch)) {
    reached_end = false;
    break;
   }
   if (READ_ONCE(inode->i_state) & (I_FREEING | I_WILL_FREE | I_NEW))
    continue;
   di = DTFS_I(inode);
   if (READ_ONCE(di->inval_seq) >= target)
    continue;
   if (S_ISDIR(inode->i_mode)) {
    WRITE_ONCE(di->dir_snapped, false);
    WRITE_ONCE(di->nocaps, false);
    WRITE_ONCE(di->ovl_absent, 0);
    WRITE_ONCE(di->inval_seq, target);
    continue;
   }
   if (!S_ISREG(inode->i_mode)) {
    WRITE_ONCE(di->nocaps, false);
    WRITE_ONCE(di->ovl_absent, 0);
    WRITE_ONCE(di->inval_seq, target);
    continue;
   }
   if (!READ_ONCE(inode->i_mapping->nrpages) && !READ_ONCE(di->digest_valid)) {
    dtfs_bump_write_gen(inode);
    WRITE_ONCE(di->nocaps, false);
    WRITE_ONCE(di->ovl_absent, 0);
    WRITE_ONCE(di->inval_seq, target);
    continue;
   }
   if (!igrab(inode))
    continue;
   WRITE_ONCE(di->inval_seq, target);
   batch[count++] = inode;
  }
  rcu_read_unlock();
  if (!count)
   break;
  for (i = 0; i < count; i++) {
   struct inode *bi = batch[i];
   struct dtfs_inode *di = DTFS_I(bi);

   WRITE_ONCE(di->nocaps, false);
   WRITE_ONCE(di->ovl_absent, 0);
   if (!READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting) &&
       !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_DIRTY) &&
       !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
    dtfs_bump_write_gen(bi);
    dtfs_dedup_invalidate_inode(bi);
    dtfs_ext_reset(bi, false);
    dtfs_digest_local_drop(bi);
    WRITE_ONCE(di->mtime_dirty, false);
    down_write(&bi->i_mapping->invalidate_lock);
    if (!mapping_tagged(bi->i_mapping, PAGECACHE_TAG_DIRTY) &&
        !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
     unmap_mapping_range(bi->i_mapping, 0, 0, 1);
     (void)invalidate_inode_pages2(bi->i_mapping);
    }
    up_write(&bi->i_mapping->invalidate_lock);
    atomic64_inc(&sbi->ev_coherence_inval);
   }
   iput(bi);
  }
  cond_resched();
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
   break;
  if (reached_end)
   break;
  if (time_after_eq(jiffies, deadline)) {
   hit_deadline = true;
   break;
  }
 }
 WRITE_ONCE(sbi->coherence_inval_cursor, reached_end ? 0 : cursor);
 if ((hit_deadline || (u64)atomic64_read(&sbi->coherence_inval_seq) > target) &&
     !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting))
  queue_work(system_unbound_wq, &sbi->coherence_inval_work);
}

static void dtfs_coherence_inval_live_inodes(struct super_block *sb)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct inode *batch[64];
 struct inode *inode;
 unsigned long cursor = 0;
 u64 target = atomic64_inc_return(&sbi->coherence_inval_seq);
 unsigned int count, i;

 for (;;) {
  bool reached_end = true;

  count = 0;
  rcu_read_lock();
  xa_for_each_start(&sbi->live_inodes, cursor, inode, cursor) {
   struct dtfs_inode *di;

   if (count == ARRAY_SIZE(batch)) {
    reached_end = false;
    break;
   }
   if (READ_ONCE(inode->i_state) & (I_FREEING | I_WILL_FREE | I_NEW))
    continue;
   di = DTFS_I(inode);
   if (READ_ONCE(di->inval_seq) >= target)
    continue;
   WRITE_ONCE(di->dir_snapped, false);
   WRITE_ONCE(di->nocaps, false);
   WRITE_ONCE(di->ovl_absent, 0);
   dtfs_bump_write_gen(inode);
   if (!S_ISREG(inode->i_mode)) {
    WRITE_ONCE(di->inval_seq, target);
    continue;
   }
   if (!igrab(inode))
    continue;
   WRITE_ONCE(di->inval_seq, target);
   batch[count++] = inode;
  }
  rcu_read_unlock();
  if (!count)
   break;
  for (i = 0; i < count; i++) {
   struct inode *bi = batch[i];
   struct dtfs_inode *di = DTFS_I(bi);

   if (!READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting)) {
    dtfs_dedup_invalidate_inode(bi);
    dtfs_ext_reset(bi, false);
    dtfs_digest_local_drop(bi);
    WRITE_ONCE(di->server_gen, 0);
    if (!mapping_tagged(bi->i_mapping, PAGECACHE_TAG_DIRTY) &&
        !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
     WRITE_ONCE(di->mtime_dirty, false);
     down_write(&bi->i_mapping->invalidate_lock);
     if (!mapping_tagged(bi->i_mapping, PAGECACHE_TAG_DIRTY) &&
         !mapping_tagged(bi->i_mapping, PAGECACHE_TAG_WRITEBACK)) {
      unmap_mapping_range(bi->i_mapping, 0, 0, 1);
      (void)invalidate_inode_pages2(bi->i_mapping);
     }
     up_write(&bi->i_mapping->invalidate_lock);
    }
    atomic64_inc(&sbi->ev_coherence_inval);
   }
   iput(bi);
  }
  cond_resched();
  if (reached_end || READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
   break;
 }
}

static int dtfs_coherence_do_recall(struct super_block *sb, u64 epoch)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 unsigned long deadline;
 int ret = 0;

 mutex_lock(&sbi->coherence_lock);
 if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting)) {
  mutex_unlock(&sbi->coherence_lock);
  return -ESHUTDOWN;
 }
 WRITE_ONCE(sbi->coherence_shared, true);
 if (epoch > READ_ONCE(sbi->coherence_epoch))
  WRITE_ONCE(sbi->coherence_epoch, epoch);
 atomic64_inc(&sbi->dedup_epoch);
 atomic64_inc(&sbi->ev_coherence_recalls);

 /* K-P0-4: drain queued attrs without latching attr_sync_stop, then flush
  * journal so client-created inos exist server-side before dirty pages land. */
 dtfs_attr_sync_drain(sbi);
 if (sbi->journal_initialized)
  ret = dtfs_journal_sync(sbi);

 if (!ret) {
  dtfs_stage_barrier_begin(sbi);
  /* K-P0-4: drain any already-queued async wb_wq frames BEFORE and INSIDE
   * the dirty-inode flush loop so transient re-dirties are caught and flushed
   * before recall completes. */
  if (sbi->wb_wq)
   flush_workqueue(sbi->wb_wq);
  deadline = jiffies + msecs_to_jiffies(10000);
  for (;;) {
   if (sbi->wb_wq)
    flush_workqueue(sbi->wb_wq);
   ret = dtfs_stage_drain_all(sbi);
   if (!ret)
    ret = dtfs_flush_sb_inodes(sb);
   if (!ret)
    ret = dtfs_flush_dirty(sb, true);
   if (!ret && sbi->wb_wq)
    flush_workqueue(sbi->wb_wq);
   if (!ret && (dtfs_dirty_pending(sb) ||
                atomic_read(&sbi->stage.fifo_count) > 0))
    ret = -EBUSY;
   if (!ret)
    break;
   if (!dtfs_wb_retryable(ret) || signal_pending(current) ||
       READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting) ||
       time_after_eq(jiffies, deadline))
    break;
   wait_event_interruptible_timeout(dtfs_pool.budget_wait, false,
                                    msecs_to_jiffies(20));
  }
  dtfs_stage_barrier_end(sbi);
  if (sbi->wb_wq)
   flush_workqueue(sbi->wb_wq);
 }

 dtfs_attr_sync_drain(sbi);
 if (!ret && sbi->journal_initialized)
  ret = dtfs_journal_sync(sbi);
 if (!ret && sbi->has_data_channel &&
     (READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER))
  ret = dtfs_data_barrier(sbi, 0, DTFS_BARRIER_FLUSH, 0);

 shrink_dcache_sb(sb);
 if (!ret && epoch >= READ_ONCE(sbi->coherence_flushed_epoch))
  WRITE_ONCE(sbi->coherence_flushed_epoch, epoch);
 mutex_unlock(&sbi->coherence_lock);
 return ret;
}

static int dtfs_coherence_do_mode(struct super_block *sb, const char *mode,
                                  const char *epoch_str)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 u64 epoch;
 int ret = 0;

 if (!strcmp(mode, "shared")) {
  if (epoch_str)
   return -EINVAL;
  mutex_lock(&sbi->coherence_lock);
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting)) {
   mutex_unlock(&sbi->coherence_lock);
   return -ESHUTDOWN;
  }
  WRITE_ONCE(sbi->coherence_shared, true);
  atomic64_inc(&sbi->dedup_epoch);
  /* K-P0-1 / K-P0-4: drain pending attr_sync (non-stopping) and journal
   * before completing the transition to shared mode. */
  dtfs_attr_sync_drain(sbi);
  if (sbi->journal_initialized)
   ret = dtfs_journal_sync(sbi);
  mutex_unlock(&sbi->coherence_lock);
  shrink_dcache_sb(sb);
  return ret;
 }
 if (!strcmp(mode, "single_writer")) {
  bool was_shared;

  if (!epoch_str || kstrtou64(epoch_str, 10, &epoch))
   return -EINVAL;
  if (!READ_ONCE(sbi->claim_done) || !READ_ONCE(sbi->claim_exclusive))
   return -EPERM;
  mutex_lock(&sbi->coherence_lock);
  if (READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting)) {
   mutex_unlock(&sbi->coherence_lock);
   return -ESHUTDOWN;
  }
  if (epoch < READ_ONCE(sbi->coherence_epoch)) {
   mutex_unlock(&sbi->coherence_lock);
   return -ESTALE;
  }
  was_shared = READ_ONCE(sbi->coherence_shared);
  if (was_shared) {
   /* K-P1-4: purge every node/clientd/live-inode cache BEFORE enabling
    * single-writer fast paths so remote writes made during shared mode
    * cannot be resurrected from stale local caches. */
   u64 cur_claim_epoch = READ_ONCE(sbi->claim_epoch);
   u64 purged;

   atomic64_inc(&sbi->dedup_epoch);
   purged = dtfs_rcache_purge_epoch(&dtfs_pool, cur_claim_epoch + 1) +
            dtfs_disk_purge_epoch(cur_claim_epoch + 1);
   if (purged)
    atomic64_add(purged, &sbi->ev_cache_epoch_purged);
   if (sbi->has_data_channel &&
       (READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER))
    (void)dtfs_data_barrier(sbi, 0, DTFS_BARRIER_INVALIDATE, 0);
   shrink_dcache_sb(sb);
   dtfs_coherence_inval_live_inodes(sb);
  }
  WRITE_ONCE(sbi->coherence_epoch, epoch);
  WRITE_ONCE(sbi->coherence_shared, false);
  mutex_unlock(&sbi->coherence_lock);
  if (!was_shared)
   shrink_dcache_sb(sb);
  return 0;
 }
 return -EINVAL;
}

static int dtfs_coherence_do_inval_ino(struct super_block *sb, u64 ino)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 struct inode *inode;

 if (!ino)
  return -EINVAL;
 /* P2-14: drop node-local disk cache entries even if the inode is evicted. */
 dtfs_disk_invalidate_ino(ino);
 inode = ilookup(sb, ino);
 if (inode) {
  if (S_ISDIR(inode->i_mode))
   WRITE_ONCE(DTFS_I(inode)->dir_snapped, false);
  else if (S_ISREG(inode->i_mode))
   dtfs_invalidate_remote_content(inode, true);
  iput(inode);
  atomic64_inc(&sbi->ev_coherence_inval_ino);
 }
 return 0;
}

static int dtfs_coherence_do_inval_all(struct super_block *sb)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);

 mutex_lock(&sbi->coherence_lock);
 WRITE_ONCE(sbi->coherence_epoch, READ_ONCE(sbi->coherence_epoch) + 1);
 atomic64_inc(&sbi->dedup_epoch);
 atomic64_inc(&sbi->coherence_inval_seq);
 atomic64_inc(&sbi->ev_coherence_inval_all);
 mutex_unlock(&sbi->coherence_lock);
 shrink_dcache_sb(sb);
 if (sbi->has_data_channel &&
     (READ_ONCE(sbi->data_caps) & DTFS_CAP_DATA_BARRIER))
  (void)dtfs_data_barrier(sbi, 0, DTFS_BARRIER_INVALIDATE, 0);
 if (sbi->coherence_inval_initialized &&
     !READ_ONCE(sbi->stopping) && !READ_ONCE(sbi->umounting))
  queue_work(system_unbound_wq, &sbi->coherence_inval_work);
 return 0;
}

static int dtfs_coherence_exec(struct super_block *sb, char *line)
{
 char *cmd, *arg1, *arg2, *extra;
 u64 val;

 cmd = dtfs_coherence_next_tok(&line);
 if (!cmd)
  return 0;
 if (!strcmp(cmd, "recall")) {
  arg1 = dtfs_coherence_next_tok(&line);
  extra = dtfs_coherence_next_tok(&line);
  if (!arg1 || extra || kstrtou64(arg1, 10, &val))
   return -EINVAL;
  return dtfs_coherence_do_recall(sb, val);
 }
 if (!strcmp(cmd, "mode")) {
  arg1 = dtfs_coherence_next_tok(&line);
  arg2 = dtfs_coherence_next_tok(&line);
  extra = dtfs_coherence_next_tok(&line);
  if (!arg1 || extra)
   return -EINVAL;
  return dtfs_coherence_do_mode(sb, arg1, arg2);
 }
 if (!strcmp(cmd, "inval_ino")) {
  arg1 = dtfs_coherence_next_tok(&line);
  extra = dtfs_coherence_next_tok(&line);
  if (!arg1 || extra || kstrtou64(arg1, 10, &val))
   return -EINVAL;
  return dtfs_coherence_do_inval_ino(sb, val);
 }
 if (!strcmp(cmd, "inval_all")) {
  extra = dtfs_coherence_next_tok(&line);
  if (extra)
   return -EINVAL;
  return dtfs_coherence_do_inval_all(sb);
 }
 return -EINVAL;
}

static ssize_t dtfs_coherence_proc_write(struct file *file,
                                         const char __user *ubuf,
                                         size_t count, loff_t *ppos)
{
 struct super_block *sb;
 char *buf, *line, *next;
 int ret = 0;

 if (!count)
  return -EINVAL;
 if (count > DTFS_COHERENCE_ADMIN_MAX)
  return -E2BIG;
 buf = kvmalloc(count + 1, GFP_KERNEL);
 if (!buf)
  return -ENOMEM;
 if (copy_from_user(buf, ubuf, count)) {
  kvfree(buf);
  return -EFAULT;
 }
 buf[count] = '\0';
 sb = dtfs_snap_sb_get(file);
 if (!sb) {
  kvfree(buf);
  return -ENODEV;
 }
 for (line = buf; line && *line && !ret; line = next) {
  next = strchr(line, '\n');
  if (next)
   *next++ = '\0';
  ret = dtfs_coherence_exec(sb, line);
 }
 kvfree(buf);
 deactivate_super(sb);
 return ret ? ret : count;
}

static int dtfs_coherence_proc_show(struct seq_file *seq, void *unused)
{
 struct super_block *sb = dtfs_snap_sb_get(seq->file);
 struct dtfs_sb *sbi;

 if (!sb) {
  seq_puts(seq, "unmounted 1\n");
  return 0;
 }
 sbi = DTFS_SB(sb);
 seq_printf(seq, "mode=%s\n",
            dtfs_is_single_writer(sbi) ? "single_writer" : "shared");
 seq_printf(seq, "coherence_epoch=%llu\n",
            (unsigned long long)READ_ONCE(sbi->coherence_epoch));
 seq_printf(seq, "flushed_epoch=%llu\n",
            (unsigned long long)READ_ONCE(sbi->coherence_flushed_epoch));
 seq_printf(seq, "exclusive=%u\n",
            READ_ONCE(sbi->claim_exclusive) ? 1U : 0U);
 deactivate_super(sb);
 return 0;
}

static int dtfs_coherence_proc_open(struct inode *inode, struct file *file)
{
 return single_open(file, dtfs_coherence_proc_show, NULL);
}

static const struct proc_ops dtfs_coherence_proc_ops = {
 .proc_open = dtfs_coherence_proc_open,
 .proc_read = seq_read,
 .proc_write = dtfs_coherence_proc_write,
 .proc_lseek = seq_lseek,
 .proc_release = single_release,
};

/* ---------------- v0.3 observability: /proc/dtfs-<id>/{limits,acl}, /sys/fs/dtfs/<id>/, IOCTL ---------------- */
static int dtfs_limits_proc_show(struct seq_file *seq, void *v)
{
 struct super_block *sb = dtfs_snap_sb_get(seq->file);
 struct dtfs_sb *sbi;

 if (!sb)
  return -ESTALE;
 sbi = DTFS_SB(sb);
 seq_printf(seq, "transport %s\n", sbi->transport_local ? "local" : "tcp");
 seq_printf(seq, "max_dirty_bytes %llu\n", READ_ONCE(sbi->max_dirty_bytes));
 seq_printf(seq, "dirty_admit_ms %u\n", READ_ONCE(sbi->dirty_admit_ms));
 seq_printf(seq, "max_inflight_rpcs %u\n", READ_ONCE(sbi->max_inflight_rpcs));
 seq_printf(seq, "max_inflight_bytes %llu\n", READ_ONCE(sbi->max_inflight_bytes));
 seq_printf(seq, "max_cached_inodes %llu\n", READ_ONCE(sbi->max_cached_inodes));
 seq_printf(seq, "max_cached_dentries %llu\n", READ_ONCE(sbi->max_cached_dentries));
 seq_printf(seq, "max_open_files %u\n", READ_ONCE(sbi->max_open_files));
 seq_printf(seq, "open_files_live %d\n", atomic_read(&sbi->open_files_live));
 seq_printf(seq, "read_iops %llu\n", READ_ONCE(sbi->read_iops));
 seq_printf(seq, "write_iops %llu\n", READ_ONCE(sbi->write_iops));
 seq_printf(seq, "meta_iops %llu\n", READ_ONCE(sbi->meta_iops));
 seq_printf(seq, "read_bytes_per_sec %llu\n", READ_ONCE(sbi->read_bytes_per_sec));
 seq_printf(seq, "write_bytes_per_sec %llu\n", READ_ONCE(sbi->write_bytes_per_sec));
 seq_printf(seq, "quota_bytes %llu\n", READ_ONCE(sbi->quota_bytes));
 seq_printf(seq, "quota_inodes %llu\n", READ_ONCE(sbi->quota_inodes));
 seq_printf(seq, "quota_used_bytes %lld\n", atomic64_read(&sbi->quota_used_bytes));
 seq_printf(seq, "quota_used_inodes %lld\n", atomic64_read(&sbi->quota_used_inodes));
 seq_printf(seq, "sha256_fmt %s\n", sbi->sha256_raw ? "raw" : "hex");
 deactivate_super(sb);
 return 0;
}

static int dtfs_limits_proc_open(struct inode *inode, struct file *file)
{
 return single_open(file, dtfs_limits_proc_show, NULL);
}

static const struct proc_ops dtfs_limits_proc_ops = {
 .proc_open = dtfs_limits_proc_open,
 .proc_read = seq_read,
 .proc_lseek = seq_lseek,
 .proc_release = single_release,
};

static const char *dtfs_acl_mode_str(u32 mode)
{
 if (mode == DTFS_ACL_MODE_ENFORCE)
  return "enforce";
 if (mode == DTFS_ACL_MODE_AUDIT)
  return "audit";
 return "off";
}

static int dtfs_acl_proc_show(struct seq_file *seq, void *v)
{
 struct super_block *sb = dtfs_snap_sb_get(seq->file);
 struct dtfs_sb *sbi;
 u32 i;

 if (!sb)
  return -ESTALE;
 sbi = DTFS_SB(sb);
 seq_printf(seq, "acl_mode %s\n", dtfs_acl_mode_str(READ_ONCE(sbi->acl_mode)));
 seq_printf(seq, "acl_default %s\n",
            READ_ONCE(sbi->acl_default) == DTFS_ACL_EFFECT_ALLOW ? "allow" : "deny");
 seq_printf(seq, "acl_denied %lld\n", atomic64_read(&sbi->ev_acl_denied));
 seq_printf(seq, "acl_audited %lld\n", atomic64_read(&sbi->ev_acl_audited));
 rcu_read_lock();
 {
  struct dtfs_acl_table *tbl = rcu_dereference(sbi->acl_table);

  seq_printf(seq, "rule_count %u\n", tbl ? tbl->count : 0U);
  if (tbl) {
   for (i = 0; i < tbl->count; i++) {
    const struct dtfs_acl_rule_pod *r = &tbl->rules[i];

    seq_printf(seq, "rule %u prefix=%.*s uid=%u gid=%u perms=0x%x prio=%u effect=%s\n",
               i, (int)r->prefix_len, r->prefix, r->uid, r->gid,
               r->perm_mask, r->priority,
               r->effect == DTFS_ACL_EFFECT_ALLOW ? "allow" : "deny");
   }
  }
 }
 rcu_read_unlock();
 deactivate_super(sb);
 return 0;
}

static int dtfs_acl_proc_open(struct inode *inode, struct file *file)
{
 return single_open(file, dtfs_acl_proc_show, NULL);
}

static const struct proc_ops dtfs_acl_proc_ops = {
 .proc_open = dtfs_acl_proc_open,
 .proc_read = seq_read,
 .proc_lseek = seq_lseek,
 .proc_release = single_release,
};

/* /sys/fs/dtfs/<mount_id>/ sysfs attributes */
struct dtfs_sysfs_attr {
 struct attribute attr;
 ssize_t (*show)(struct dtfs_sb *sbi, char *buf);
};

static ssize_t dtfs_sysfs_show(struct kobject *kobj, struct attribute *attr, char *buf)
{
 struct dtfs_sb *sbi = container_of(kobj, struct dtfs_sb, kobj);
 struct dtfs_sysfs_attr *da = container_of(attr, struct dtfs_sysfs_attr, attr);

 return da->show(sbi, buf);
}

static const struct sysfs_ops dtfs_sysfs_ops = {
 .show = dtfs_sysfs_show,
};

static void dtfs_kobj_release(struct kobject *kobj)
{
 struct dtfs_sb *sbi = container_of(kobj, struct dtfs_sb, kobj);

 complete(&sbi->kobj_unreg);
}

static ssize_t dtfs_sf_transport_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "%s\n", sbi->transport_local ? "local" : "tcp");
}
static ssize_t dtfs_sf_dirty_bytes_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "%lld\n",
                   sbi->budget ? atomic64_read(&sbi->budget->dirty_bytes) : 0LL);
}
static ssize_t dtfs_sf_cached_inodes_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "%lld\n",
                   sbi->budget ? atomic64_read(&sbi->budget->inodes_live) : 0LL);
}
static ssize_t dtfs_sf_cached_dentries_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "%lld\n", atomic64_read(&sbi->cached_dentries));
}
static ssize_t dtfs_sf_open_files_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "%d\n", atomic_read(&sbi->open_files_live));
}
static ssize_t dtfs_sf_wb_terminal_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "%lld\n", atomic64_read(&sbi->ev_wb_terminal_errors));
}
static ssize_t dtfs_sf_limits_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf,
  "max_dirty_bytes=%llu max_inflight_rpcs=%u max_inflight_bytes=%llu "
  "max_cached_inodes=%llu max_cached_dentries=%llu max_open_files=%u "
  "read_iops=%llu write_iops=%llu meta_iops=%llu "
  "read_bytes_per_sec=%llu write_bytes_per_sec=%llu\n",
  READ_ONCE(sbi->max_dirty_bytes), READ_ONCE(sbi->max_inflight_rpcs),
  READ_ONCE(sbi->max_inflight_bytes), READ_ONCE(sbi->max_cached_inodes),
  READ_ONCE(sbi->max_cached_dentries), READ_ONCE(sbi->max_open_files),
  READ_ONCE(sbi->read_iops), READ_ONCE(sbi->write_iops),
  READ_ONCE(sbi->meta_iops), READ_ONCE(sbi->read_bytes_per_sec),
  READ_ONCE(sbi->write_bytes_per_sec));
}
static ssize_t dtfs_sf_quota_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf,
  "quota_bytes=%llu quota_used_bytes=%lld quota_inodes=%llu quota_used_inodes=%lld denied=%lld\n",
  READ_ONCE(sbi->quota_bytes), atomic64_read(&sbi->quota_used_bytes),
  READ_ONCE(sbi->quota_inodes), atomic64_read(&sbi->quota_used_inodes),
  atomic64_read(&sbi->ev_quota_denied));
}
static ssize_t dtfs_sf_acl_show(struct dtfs_sb *sbi, char *buf)
{
 return sysfs_emit(buf, "mode=%s default=%s denied=%lld audited=%lld\n",
  dtfs_acl_mode_str(READ_ONCE(sbi->acl_mode)),
  READ_ONCE(sbi->acl_default) == DTFS_ACL_EFFECT_ALLOW ? "allow" : "deny",
  atomic64_read(&sbi->ev_acl_denied), atomic64_read(&sbi->ev_acl_audited));
}

#define DTFS_SF_ATTR(_name, _fn) \
 static struct dtfs_sysfs_attr dtfs_attr_##_name = { \
  .attr = { .name = #_name, .mode = 0444 }, \
  .show = _fn, \
 }
DTFS_SF_ATTR(transport, dtfs_sf_transport_show);
DTFS_SF_ATTR(dirty_bytes, dtfs_sf_dirty_bytes_show);
DTFS_SF_ATTR(cached_inodes, dtfs_sf_cached_inodes_show);
DTFS_SF_ATTR(cached_dentries, dtfs_sf_cached_dentries_show);
DTFS_SF_ATTR(open_files, dtfs_sf_open_files_show);
DTFS_SF_ATTR(wb_terminal_errors, dtfs_sf_wb_terminal_show);
DTFS_SF_ATTR(limits, dtfs_sf_limits_show);
DTFS_SF_ATTR(quota, dtfs_sf_quota_show);
DTFS_SF_ATTR(acl, dtfs_sf_acl_show);

static struct attribute *dtfs_sysfs_attrs[] = {
 &dtfs_attr_transport.attr,
 &dtfs_attr_dirty_bytes.attr,
 &dtfs_attr_cached_inodes.attr,
 &dtfs_attr_cached_dentries.attr,
 &dtfs_attr_open_files.attr,
 &dtfs_attr_wb_terminal_errors.attr,
 &dtfs_attr_limits.attr,
 &dtfs_attr_quota.attr,
 &dtfs_attr_acl.attr,
 NULL,
};
ATTRIBUTE_GROUPS(dtfs_sysfs);

static const struct kobj_type dtfs_kobj_type = {
 .release = dtfs_kobj_release,
 .sysfs_ops = &dtfs_sysfs_ops,
 .default_groups = dtfs_sysfs_groups,
};

static int dtfs_sysfs_mount_register(struct dtfs_sb *sbi)
{
 int ret;

 if (!dtfs_sysfs_kset)
  return 0;
 init_completion(&sbi->kobj_unreg);
 sbi->kobj.kset = dtfs_sysfs_kset;
 ret = kobject_init_and_add(&sbi->kobj, &dtfs_kobj_type, NULL,
                            "%llu", sbi->mount_id);
 if (ret) {
  kobject_put(&sbi->kobj);
  return ret;
 }
 sbi->kobj_registered = true;
 return 0;
}

static void dtfs_sysfs_mount_unregister(struct dtfs_sb *sbi)
{
 if (!sbi->kobj_registered)
  return;
 sbi->kobj_registered = false;
 kobject_del(&sbi->kobj);
 kobject_put(&sbi->kobj);
 wait_for_completion(&sbi->kobj_unreg);
}

static long dtfs_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
 struct inode *inode = file_inode(file);
 struct dtfs_sb *sbi = DTFS_SB(inode->i_sb);

 switch (cmd) {
 case DTFS_IOCTL_GET_LIMITS: {
  struct dtfs_ioctl_limits lim = {};

  lim.max_dirty_bytes = READ_ONCE(sbi->max_dirty_bytes);
  lim.max_inflight_rpcs = READ_ONCE(sbi->max_inflight_rpcs);
  lim.max_inflight_bytes = READ_ONCE(sbi->max_inflight_bytes);
  lim.max_cached_inodes = READ_ONCE(sbi->max_cached_inodes);
  lim.max_cached_dentries = READ_ONCE(sbi->max_cached_dentries);
  lim.cache_disk_bytes = READ_ONCE(sbi->cache_disk.bytes);
  lim.max_open_files = READ_ONCE(sbi->max_open_files);
  lim.read_iops = READ_ONCE(sbi->read_iops);
  lim.write_iops = READ_ONCE(sbi->write_iops);
  lim.meta_iops = READ_ONCE(sbi->meta_iops);
  lim.read_bytes_per_sec = READ_ONCE(sbi->read_bytes_per_sec);
  lim.write_bytes_per_sec = READ_ONCE(sbi->write_bytes_per_sec);
  lim.quota_bytes = READ_ONCE(sbi->quota_bytes);
  lim.quota_inodes = READ_ONCE(sbi->quota_inodes);
  lim.dirty_admit_ms = READ_ONCE(sbi->dirty_admit_ms);
  lim.acl_mode = READ_ONCE(sbi->acl_mode);
  lim.acl_default = READ_ONCE(sbi->acl_default);
  if (copy_to_user((void __user *)arg, &lim, sizeof(lim)))
   return -EFAULT;
  return 0;
 }
 case DTFS_IOCTL_SET_LIMITS: {
  struct dtfs_ioctl_limits lim;

  if (!capable(CAP_SYS_ADMIN))
   return -EPERM;
  if (copy_from_user(&lim, (const void __user *)arg, sizeof(lim)))
   return -EFAULT;
  if (lim.acl_mode > DTFS_ACL_MODE_AUDIT ||
      lim.acl_default > DTFS_ACL_EFFECT_ALLOW)
   return -EINVAL;
  WRITE_ONCE(sbi->max_dirty_bytes, lim.max_dirty_bytes);
  WRITE_ONCE(sbi->max_inflight_rpcs, lim.max_inflight_rpcs);
  WRITE_ONCE(sbi->max_inflight_bytes, lim.max_inflight_bytes);
  if (lim.max_cached_inodes)
   WRITE_ONCE(sbi->max_cached_inodes, lim.max_cached_inodes);
  if (lim.max_cached_dentries)
   WRITE_ONCE(sbi->max_cached_dentries, lim.max_cached_dentries);
  WRITE_ONCE(sbi->cache_disk.bytes, lim.cache_disk_bytes);
  if (lim.max_open_files)
   WRITE_ONCE(sbi->max_open_files, lim.max_open_files);
  WRITE_ONCE(sbi->read_iops, lim.read_iops);
  WRITE_ONCE(sbi->write_iops, lim.write_iops);
  WRITE_ONCE(sbi->meta_iops, lim.meta_iops);
  WRITE_ONCE(sbi->read_bytes_per_sec, lim.read_bytes_per_sec);
  WRITE_ONCE(sbi->write_bytes_per_sec, lim.write_bytes_per_sec);
  WRITE_ONCE(sbi->quota_bytes, lim.quota_bytes);
  WRITE_ONCE(sbi->quota_inodes, lim.quota_inodes);
  if (lim.dirty_admit_ms)
   WRITE_ONCE(sbi->dirty_admit_ms, clamp_t(u32, lim.dirty_admit_ms, 50U, 300000U));
  WRITE_ONCE(sbi->acl_mode, lim.acl_mode);
  WRITE_ONCE(sbi->acl_default, lim.acl_default);
  dtfs_gcra_reinit(sbi);
  return 0;
 }
 case DTFS_IOCTL_GET_QUOTA: {
  struct dtfs_ioctl_quota q = {};

  q.quota_bytes = READ_ONCE(sbi->quota_bytes);
  q.quota_inodes = READ_ONCE(sbi->quota_inodes);
  q.used_bytes = (u64)max_t(s64, atomic64_read(&sbi->quota_used_bytes), 0);
  q.used_inodes = (u64)max_t(s64, atomic64_read(&sbi->quota_used_inodes), 0);
  q.dirty_bytes = sbi->budget ?
                  (u64)max_t(s64, atomic64_read(&sbi->budget->dirty_bytes), 0) : 0;
  q.wb_terminal_errors = (u64)atomic64_read(&sbi->ev_wb_terminal_errors);
  q.open_files = (u32)max_t(int, atomic_read(&sbi->open_files_live), 0);
  q.inflight_rpcs = (u32)max_t(int, atomic_read(&sbi->inflight_rpcs), 0);
  if (copy_to_user((void __user *)arg, &q, sizeof(q)))
   return -EFAULT;
  return 0;
 }
 case DTFS_IOCTL_SET_ACL_RULES: {
  struct dtfs_ioctl_acl_table hdr;
  struct dtfs_acl_rule_pod *rules = NULL;
  int ret;

  if (!capable(CAP_SYS_ADMIN))
   return -EPERM;
  if (copy_from_user(&hdr, (const void __user *)arg, sizeof(hdr)))
   return -EFAULT;
  if (hdr.rule_count > DTFS_ACL_MAX_RULES)
   return -EINVAL;
  if (hdr.rule_count) {
   rules = kvcalloc(hdr.rule_count, sizeof(*rules), GFP_KERNEL);
   if (!rules)
    return -ENOMEM;
   if (copy_from_user(rules,
                      (const void __user *)((const u8 __user *)arg + sizeof(hdr)),
                      hdr.rule_count * sizeof(*rules))) {
    kvfree(rules);
    return -EFAULT;
   }
  }
  ret = dtfs_acl_replace_table(sbi, hdr.mode, hdr.default_effect,
                               rules, hdr.rule_count);
  kvfree(rules);
  return ret;
 }
 default:
  return -ENOTTY;
 }
}
static int dtfs_show_options(struct seq_file *seq, struct dentry *root)
{
 struct dtfs_sb *sbi = DTFS_SB(root->d_sb);
 seq_printf(seq, ",transport=%s", sbi->transport_local ? "local" : "tcp");
 if (!sbi->transport_local)
  seq_printf(seq, ",addr=%pI4,port=%u",
             &sbi->address.sin_addr.s_addr, ntohs(sbi->address.sin_port));
 seq_printf(seq, ",root_ino=%llu,cache_bytes=%llu,page_cache_bytes=%llu,dedup_bytes=%llu,rcache_bytes=%llu,rpc_slots=%u,sock_buf_bytes=%llu,dirty_age_ms=%u",
  sbi->root_ino, sbi->cache_bytes, sbi->page_cache_bytes, sbi->dedup_budget,
  sbi->rcache_budget, sbi->slots_count, sbi->sock_buf_bytes, sbi->dirty_age_ms);
 if (READ_ONCE(sbi->max_dirty_bytes))
  seq_printf(seq, ",max_dirty_bytes=%llu", READ_ONCE(sbi->max_dirty_bytes));
 if (READ_ONCE(sbi->max_inflight_rpcs))
  seq_printf(seq, ",max_inflight_rpcs=%u", READ_ONCE(sbi->max_inflight_rpcs));
 if (READ_ONCE(sbi->max_inflight_bytes))
  seq_printf(seq, ",max_inflight_bytes=%llu", READ_ONCE(sbi->max_inflight_bytes));
 seq_printf(seq, ",max_cached_inodes=%llu,max_cached_dentries=%llu,max_open_files=%u",
            READ_ONCE(sbi->max_cached_inodes), READ_ONCE(sbi->max_cached_dentries),
            READ_ONCE(sbi->max_open_files));
 if (READ_ONCE(sbi->read_iops))
  seq_printf(seq, ",read_iops=%llu", READ_ONCE(sbi->read_iops));
 if (READ_ONCE(sbi->write_iops))
  seq_printf(seq, ",write_iops=%llu", READ_ONCE(sbi->write_iops));
 if (READ_ONCE(sbi->meta_iops))
  seq_printf(seq, ",meta_iops=%llu", READ_ONCE(sbi->meta_iops));
 if (READ_ONCE(sbi->read_bytes_per_sec))
  seq_printf(seq, ",read_bytes_per_sec=%llu", READ_ONCE(sbi->read_bytes_per_sec));
 if (READ_ONCE(sbi->write_bytes_per_sec))
  seq_printf(seq, ",write_bytes_per_sec=%llu", READ_ONCE(sbi->write_bytes_per_sec));
 if (READ_ONCE(sbi->quota_bytes))
  seq_printf(seq, ",quota_bytes=%llu", READ_ONCE(sbi->quota_bytes));
 if (READ_ONCE(sbi->quota_inodes))
  seq_printf(seq, ",quota_inodes=%llu", READ_ONCE(sbi->quota_inodes));
 if (READ_ONCE(sbi->acl_mode) != DTFS_ACL_MODE_OFF)
  seq_printf(seq, ",acl_mode=%s,acl_default=%s",
             dtfs_acl_mode_str(READ_ONCE(sbi->acl_mode)),
             READ_ONCE(sbi->acl_default) == DTFS_ACL_EFFECT_ALLOW ? "allow" : "deny");
 if (sbi->sha256_raw)
  seq_puts(seq, ",sha256_fmt=raw");
 if (sbi->claim_exclusive)
  seq_puts(seq, ",exclusive=1");
 if (sbi->has_data_channel)
  seq_printf(seq, ",data_addr=%pI4,data_port=%u",
             &sbi->data_address.sin_addr.s_addr,
             ntohs(sbi->data_address.sin_port));
 if (sbi->local_meta_opt)
  seq_puts(seq, ",local_meta=on");
 if (sbi->cache_disk_dirty_bytes == U64_MAX)
  seq_puts(seq, ",cache_disk_dirty=on");
 else if (sbi->cache_disk_dirty_bytes)
  seq_printf(seq, ",cache_disk_dirty_bytes=%llu",
             sbi->cache_disk_dirty_bytes);
 if (sbi->fsync_memory)
  seq_puts(seq, ",fsync=memory");
 if (sbi->meta_batch_off)
  seq_puts(seq, ",meta_batch=off");
 if (sbi->statfs_usage == DTFS_STATFS_USAGE_PATH)
  seq_puts(seq, ",statfs_usage=path");
 seq_printf(seq, ",prefetch=%u,prefetch_wait_ms=%u,prefetch_max_blob_bytes=%llu",
            sbi->prefetch_enabled ? 1U : 0U, sbi->prefetch_wait_ms,
            sbi->prefetch_max_blob_bytes);
 if (sbi->cache_disk.enabled)
  seq_printf(seq, ",cache_disk=on,cache_disk_path=%s,cache_disk_bytes=%llu,cache_disk_percent=%u,cache_disk_verify=%u",
             sbi->cache_disk.path, sbi->cache_disk.bytes,
             sbi->cache_disk.percent, sbi->cache_disk.verify ? 1U : 0U);
 if(sbi->read_bps!=U64_MAX)seq_printf(seq,",read_bps=%llu",sbi->read_bps);
 if(sbi->write_bps!=U64_MAX)seq_printf(seq,",write_bps=%llu",sbi->write_bps);
 return 0;
}
/* Rate hot-update: `mount -o remount,read_bps=N[,write_bps=M]`.  This is the
 * wake-up path for a rate=0 pause; waiters re-read the rate every poll. */
static int dtfs_remount(struct super_block *sb, int *flags, char *data)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 char *options, *cursor, *part, *value;
 u64 read_bps = sbi->read_bps, write_bps = sbi->write_bps;
 u64 read_iops = READ_ONCE(sbi->read_iops);
 u64 write_iops = READ_ONCE(sbi->write_iops);
 u64 meta_iops = READ_ONCE(sbi->meta_iops);
 u64 read_bytes_per_sec = READ_ONCE(sbi->read_bytes_per_sec);
 u64 write_bytes_per_sec = READ_ONCE(sbi->write_bytes_per_sec);
 u64 max_dirty_bytes = READ_ONCE(sbi->max_dirty_bytes);
 u64 quota_bytes = READ_ONCE(sbi->quota_bytes);
 u64 quota_inodes = READ_ONCE(sbi->quota_inodes);
 u32 max_open_files = READ_ONCE(sbi->max_open_files);
 u32 acl_mode = READ_ONCE(sbi->acl_mode);
 u32 acl_default = READ_ONCE(sbi->acl_default);
 unsigned int seen = 0;
 int ret = 0;
 if (!data)
  return -EINVAL;
 options = kstrdup(data, GFP_KERNEL);
 if (!options)
  return -ENOMEM;
 cursor = options;
 while ((part = strsep(&cursor, ",")) != NULL) {
  if (!*part)
   continue;
  value = strchr(part, '=');
  if (!value) {
   /* LSM bookkeeping options may appear bare. */
   if (!strcmp(part, "seclabel") || !strcmp(part, "context"))
    continue;
   ret = -EINVAL;
   break;
  }
  *value++ = 0;
  if (!strcmp(part, "read_bps")) {
   if (seen & BIT(0)) { ret = -EINVAL; break; }
   seen |= BIT(0);
   ret = kstrtou64(value, 10, &read_bps);
  } else if (!strcmp(part, "write_bps")) {
   if (seen & BIT(1)) { ret = -EINVAL; break; }
   seen |= BIT(1);
   ret = kstrtou64(value, 10, &write_bps);
  } else if (!strcmp(part, "read_iops")) {
   if (seen & BIT(2)) { ret = -EINVAL; break; }
   seen |= BIT(2);
   ret = kstrtou64(value, 10, &read_iops);
  } else if (!strcmp(part, "write_iops")) {
   if (seen & BIT(3)) { ret = -EINVAL; break; }
   seen |= BIT(3);
   ret = kstrtou64(value, 10, &write_iops);
  } else if (!strcmp(part, "meta_iops")) {
   if (seen & BIT(4)) { ret = -EINVAL; break; }
   seen |= BIT(4);
   ret = kstrtou64(value, 10, &meta_iops);
  } else if (!strcmp(part, "read_bytes_per_sec")) {
   if (seen & BIT(5)) { ret = -EINVAL; break; }
   seen |= BIT(5);
   ret = kstrtou64(value, 10, &read_bytes_per_sec);
  } else if (!strcmp(part, "write_bytes_per_sec")) {
   if (seen & BIT(6)) { ret = -EINVAL; break; }
   seen |= BIT(6);
   ret = kstrtou64(value, 10, &write_bytes_per_sec);
  } else if (!strcmp(part, "max_dirty_bytes")) {
   if (seen & BIT(7)) { ret = -EINVAL; break; }
   seen |= BIT(7);
   ret = kstrtou64(value, 10, &max_dirty_bytes);
  } else if (!strcmp(part, "quota_bytes")) {
   if (seen & BIT(8)) { ret = -EINVAL; break; }
   seen |= BIT(8);
   ret = kstrtou64(value, 10, &quota_bytes);
  } else if (!strcmp(part, "quota_inodes")) {
   if (seen & BIT(9)) { ret = -EINVAL; break; }
   seen |= BIT(9);
   ret = kstrtou64(value, 10, &quota_inodes);
  } else if (!strcmp(part, "max_open_files")) {
   if (seen & BIT(10)) { ret = -EINVAL; break; }
   seen |= BIT(10);
   ret = kstrtou32(value, 10, &max_open_files);
  } else if (!strcmp(part, "acl_mode")) {
   if (seen & BIT(11)) { ret = -EINVAL; break; }
   seen |= BIT(11);
   if (!strcmp(value, "off")) acl_mode = DTFS_ACL_MODE_OFF;
   else if (!strcmp(value, "enforce")) acl_mode = DTFS_ACL_MODE_ENFORCE;
   else if (!strcmp(value, "audit")) acl_mode = DTFS_ACL_MODE_AUDIT;
   else ret = -EINVAL;
  } else if (!strcmp(part, "acl_default")) {
   if (seen & BIT(12)) { ret = -EINVAL; break; }
   seen |= BIT(12);
   if (!strcmp(value, "allow")) acl_default = DTFS_ACL_EFFECT_ALLOW;
   else if (!strcmp(value, "deny")) acl_default = DTFS_ACL_EFFECT_DENY;
   else ret = -EINVAL;
  } else if (!strcmp(part, "seclabel") || !strcmp(part, "context")) {
   continue; /* VFS/LSM bookkeeping options */
  } else {
   ret = -EINVAL;
   break;
  }
  if (ret)
   break;
 }
 kfree(options);
 if (ret)
  return ret;
 if (!seen)
  return -EINVAL;
 mutex_lock(&sbi->read_rate_lock);
 WRITE_ONCE(sbi->read_bps, read_bps);
 mutex_unlock(&sbi->read_rate_lock);
 mutex_lock(&sbi->write_rate_lock);
 WRITE_ONCE(sbi->write_bps, write_bps);
 mutex_unlock(&sbi->write_rate_lock);
 WRITE_ONCE(sbi->read_iops, read_iops);
 WRITE_ONCE(sbi->write_iops, write_iops);
 WRITE_ONCE(sbi->meta_iops, meta_iops);
 WRITE_ONCE(sbi->read_bytes_per_sec, read_bytes_per_sec);
 WRITE_ONCE(sbi->write_bytes_per_sec, write_bytes_per_sec);
 WRITE_ONCE(sbi->max_dirty_bytes, max_dirty_bytes);
 WRITE_ONCE(sbi->quota_bytes, quota_bytes);
 WRITE_ONCE(sbi->quota_inodes, quota_inodes);
 WRITE_ONCE(sbi->max_open_files, max_open_files);
 WRITE_ONCE(sbi->acl_mode, acl_mode);
 WRITE_ONCE(sbi->acl_default, acl_default);
 dtfs_gcra_reinit(sbi);
 return 0;
}
static void dtfs_lease_work(struct work_struct *work)
{
 struct dtfs_sb *sbi=container_of(to_delayed_work(work),struct dtfs_sb,lease_work);
 if(READ_ONCE(sbi->stopping))return;
 dtfs_rpc(sbi->sb,DTFS_HEARTBEAT,0,0,0,0,0,NULL,0,NULL,0,NULL);
 if (sbi->has_data_channel && sbi->data_slots && !READ_ONCE(sbi->stopping)) {
  struct dtfs_slot *dslot = dtfs_begin_op_pool(sbi->sb, sbi->data_slots,
                                               DTFS_HEARTBEAT,
                                               jiffies + msecs_to_jiffies(5000));
  if (!IS_ERR(dslot)) {
   size_t dlen = 0;

   (void)dtfs_exchange(sbi, dslot, DTFS_HEARTBEAT, 0, 0, 0, 0, 0, 0, &dlen);
   dtfs_slot_put(sbi, dslot);
  }
 }
 if(!READ_ONCE(sbi->stopping))queue_delayed_work(system_unbound_wq,&sbi->lease_work,30*HZ);
}
/* High-watermark page-pool maintenance: once the mount's page budget crosses
 * 85% of its cap, evict clean pages in the background until it falls below
 * 75%.  Foreground admission then almost never meets a full budget, so
 * allocation latency stops depending on how fast a fault storm can drive
 * synchronous reclaim (the slow rounds in the concurrent-build campaign). */
#define DTFS_POOL_WATCH_MS 500U
#define DTFS_POOL_HIGH_PCT 85U
#define DTFS_POOL_LOW_PCT 75U
/* D3: node-wide drain observation.  Runs from every mount's 500 ms
 * pool-watch tick but samples once per node (atomic gate), so the EWMA and
 * the STALLED transitions share one time base regardless of how many mounts
 * ride the pool.  Atomics only: no new locks, no sleeps. */
static void dtfs_drain_sample(struct dtfs_sb *sbi)
{
 struct dtfs_pool *pool = &dtfs_pool;
 unsigned long now = jiffies;
 unsigned long last;
 u64 drained, prev_drained, dirty, prev_dirty, elapsed, rate, ewma;
 s64 streak;
 bool progress;

 /* 1. Per-mount drain state (0.1.5): isolate each mount's stall detection from
  * unrelated sibling mounts (e.g. a dead or EMFILE mount holding dirty bytes
  * must never poison a healthy mount's write/read admission with -EBUSY). */
 {
  unsigned long mlast = (unsigned long)atomic64_read(&sbi->drain_sample_jiffies);
  if (!mlast || time_after_eq(now, mlast + msecs_to_jiffies(DTFS_POOL_WATCH_MS))) {
   if (atomic64_cmpxchg(&sbi->drain_sample_jiffies, (s64)mlast, (s64)now) == (s64)mlast) {
    u64 mdrained = (u64)max_t(s64, atomic64_read(&sbi->ev_wb_drained_bytes), (s64)0);
    u64 mdirty = sbi->budget ? (u64)max_t(s64, atomic64_read(&sbi->budget->dirty_bytes), (s64)0) : 0;
    u64 prev_mdrained = (u64)max_t(s64, atomic64_read(&sbi->drain_last_drained), (s64)0);
    u64 prev_mdirty = (u64)max_t(s64, atomic64_read(&sbi->drain_last_dirty), (s64)0);
    u64 melapsed = mlast ? (unsigned long)(now - mlast) : msecs_to_jiffies(DTFS_POOL_WATCH_MS);
    u64 mrate, mewma, mhigh = dtfs_dirty_high_bytes(sbi), mlow = dtfs_dirty_low_bytes(sbi);
    u64 mdp = dtfs_mount_dirty_pending_bytes(sbi);
    bool mprogress;

    if (!melapsed)
     melapsed = 1;
    atomic64_set(&sbi->drain_last_drained, (s64)mdrained);
    atomic64_set(&sbi->drain_last_dirty, (s64)mdirty);
    mrate = mdrained > prev_mdrained ? (mdrained - prev_mdrained) * HZ / melapsed : 0;
    mewma = (u64)max_t(s64, atomic64_read(&sbi->drain_rate_bps), (s64)0);
    mewma = (7 * mewma + mrate) / 8;
    atomic64_set(&sbi->drain_rate_bps, (s64)mewma);
    mprogress = mdrained > prev_mdrained ||
                (prev_mdirty > mdirty &&
                 prev_mdirty - mdirty >= max_t(u64, mhigh / 1000, PAGE_SIZE)) ||
                (!mdirty && !prev_mdirty);
    if (mprogress) {
     s64 mstreak;
     atomic64_set(&sbi->drain_last_progress, (s64)now);
     mstreak = atomic64_read(&sbi->drain_progress_streak);
     if (mstreak < 8)
      atomic64_set(&sbi->drain_progress_streak, mstreak + 1);
     if (dtfs_drain_stalled(sbi) &&
         atomic64_read(&sbi->drain_progress_streak) >= 2) {
      atomic_set(&sbi->drain_state,
                 mdp > mlow ? DTFS_DRAIN_THROTTLED : DTFS_DRAIN_HEALTHY);
      atomic64_inc(&sbi->drain_recover_events);
     }
    } else {
     atomic64_set(&sbi->drain_progress_streak, 0);
    }
    {
     unsigned int stall_ms = READ_ONCE(dtfs_drain_stall_ms);
     u64 avail = dtfs_pool_available();
     u64 floor = dtfs_pool_meta_floor();
     unsigned long mlast_prog = (unsigned long)atomic64_read(&sbi->drain_last_progress);

     if (stall_ms && !READ_ONCE(sbi->umounting) && !READ_ONCE(sbi->stopping) &&
         !READ_ONCE(sbi->dirty_dispatch_stop) && !dtfs_drain_stalled(sbi) &&
         (mdp >= mhigh || (avail <= floor && mdirty > 0)) &&
         time_after_eq(now, mlast_prog +
                            msecs_to_jiffies(min_t(unsigned int, stall_ms, 600000U)))) {
      atomic_set(&sbi->drain_state, DTFS_DRAIN_STALLED);
      atomic64_inc(&sbi->drain_stall_events);
      pr_warn("dtfs: mount_id=%llu site=drain_stall dirty=%llu pending=%llu inflight=%lld pool_avail=%llu high=%llu low=%llu wb_queued=%d wb_active=%d wb_jobs=%d -> STALLED\n",
              sbi->mount_id, mdirty, mdp,
              sbi->budget ? atomic64_read(&sbi->budget->wb_inflight_bytes) : 0LL,
              avail, mhigh, mlow, atomic_read(&sbi->wb_queued),
              atomic_read(&sbi->wb_active), atomic_read(&sbi->wb_jobs));
      dtfs_dirty_kick_all(sbi);
      dtfs_reclaim_clean(sbi->sb, true);
     }
    }
   }
  }
 }

 /* 2. Node-wide pool drain observation & EWMA (for pool telemetry and
  * cross-mount pressure kicks when node headroom actually drops to floor). */
 last = (unsigned long)atomic64_read(&pool->drain_sample_jiffies);
 if (last && time_before(now, last + msecs_to_jiffies(DTFS_POOL_WATCH_MS)))
  return;
 if (atomic64_cmpxchg(&pool->drain_sample_jiffies, (s64)last,
                      (s64)now) != (s64)last)
  return;
 drained = (u64)max_t(s64, atomic64_read(&pool->wb_drained_bytes), (s64)0);
 dirty = (u64)max_t(s64, atomic64_read(&pool->dirty_bytes), (s64)0);
 prev_drained = (u64)max_t(s64, atomic64_read(&pool->drain_last_drained),
                           (s64)0);
 prev_dirty = (u64)max_t(s64, atomic64_read(&pool->drain_last_dirty),
                         (s64)0);
 atomic64_set(&pool->drain_last_drained, (s64)drained);
 atomic64_set(&pool->drain_last_dirty, (s64)dirty);
 /* G11 W4: a server acknowledgement is the only progress signal that a
  * black-holed TCP cannot fake (local staging also lowers dirty_bytes). */
 if (drained > prev_drained)
  atomic64_set(&pool->drain_last_ack_jiffies, (s64)now);
 elapsed = last ? (unsigned long)(now - last)
                : msecs_to_jiffies(DTFS_POOL_WATCH_MS);
 if (!elapsed)
  elapsed = 1;
 rate = drained > prev_drained ? (drained - prev_drained) * HZ / elapsed : 0;
 ewma = (u64)max_t(s64, atomic64_read(&pool->drain_rate_bps), (s64)0);
 ewma = (7 * ewma + rate) / 8;
 atomic64_set(&pool->drain_rate_bps, (s64)ewma);
 progress = drained > prev_drained ||
            (prev_dirty > dirty &&
             prev_dirty - dirty >= READ_ONCE(pool->cap) / 1000) ||
            (!dirty && !prev_dirty);
 if (progress) {
  atomic64_set(&pool->drain_last_progress, (s64)now);
  streak = atomic64_read(&pool->drain_progress_streak);
  if (streak < 8)
   atomic64_set(&pool->drain_progress_streak, streak + 1);
  if (atomic_read(&pool->drain_state) == DTFS_DRAIN_STALLED &&
      atomic64_read(&pool->drain_progress_streak) >= 2) {
   u64 dp = dtfs_dirty_pending_bytes();
   u64 pct = clamp_t(uint, READ_ONCE(dtfs_dirty_high_pct), 0U, 95U);
   u64 pool_high = div64_u64(READ_ONCE(pool->cap) * pct, 100);
   u64 pool_low = div64_u64(pool_high * clamp_t(uint, READ_ONCE(dtfs_dirty_low_pct), 1U, 95U), 100);

   atomic_set(&pool->drain_state,
              dp > pool_low ? DTFS_DRAIN_THROTTLED : DTFS_DRAIN_HEALTHY);
   atomic64_inc(&pool->drain_recover_events);
  }
 } else {
  atomic64_set(&pool->drain_progress_streak, 0);
 }
 {
  unsigned int stall_ms = READ_ONCE(dtfs_drain_stall_ms);
  u64 dp = dtfs_dirty_pending_bytes();
  u64 pct = clamp_t(uint, READ_ONCE(dtfs_dirty_high_pct), 0U, 95U);
  u64 pool_high = div64_u64(READ_ONCE(pool->cap) * pct, 100);
  u64 avail = dtfs_pool_available();
  u64 floor = dtfs_pool_meta_floor();
  unsigned long last_progress =
   (unsigned long)atomic64_read(&pool->drain_last_progress);

  if (!stall_ms || atomic_read(&pool->drain_state) == DTFS_DRAIN_STALLED)
   return;
  if ((dp < pool_high && !(avail <= floor && dirty > 0)) ||
      time_before(now, last_progress +
                       msecs_to_jiffies(min_t(unsigned int, stall_ms,
                                              600000U))))
   return;
  atomic_set(&pool->drain_state, DTFS_DRAIN_STALLED);
  atomic64_inc(&pool->drain_stall_events);
  /* Kick all mounts holding dirty bytes so a clean sibling doesn't miss them. */
  if (mutex_trylock(&pool->lock)) {
   struct dtfs_sb *peer;

   list_for_each_entry(peer, &pool->mounts, pool_node) {
    if (peer->budget && atomic64_read(&peer->budget->dirty_bytes) > 0 &&
        !READ_ONCE(peer->stopping) && !READ_ONCE(peer->dirty_dispatch_stop))
     dtfs_dirty_kick_all(peer);
   }
   mutex_unlock(&pool->lock);
  }
 }
}
static void dtfs_slot_watch_trim_pool(struct dtfs_sb *sbi,
                                      struct dtfs_slot_pool *pool)
{
 unsigned long idle_j = msecs_to_jiffies(clamp_t(unsigned int,
  READ_ONCE(dtfs_param_slot_idle_ms), 200U, 600000U));
 unsigned int floor;
 unsigned int i;

 if (!pool || !pool->slots || READ_ONCE(sbi->stopping) || READ_ONCE(sbi->umounting))
  return;
 floor = max_t(unsigned int, READ_ONCE(pool->min_slots), 1U);
 /* 1. Immediately reap any surplus slot above active_slots (probe rollback). */
 for (i = floor; i < pool->slots_count; i++) {
  struct dtfs_slot *slot = &pool->slots[i];

  if (i < READ_ONCE(pool->active_slots))
   continue;
  if (!READ_ONCE(slot->socket) && !READ_ONCE(slot->buffer) &&
      !READ_ONCE(slot->charged))
   continue;
  if (!mutex_trylock(&slot->lock))
   continue;
  spin_lock(&pool->queue_lock);
  if (i >= pool->active_slots && pool->permits_inuse <= pool->active_slots) {
   spin_unlock(&pool->queue_lock);
   dtfs_surplus_slot_release_locked(sbi, slot);
  } else {
   spin_unlock(&pool->queue_lock);
  }
  mutex_unlock(&slot->lock);
 }
 /* 2. Shrink idle surplus connections back toward floor one step per watch tick. */
 i = READ_ONCE(pool->active_slots);
 if (i > floor && i <= pool->slots_count) {
  struct dtfs_slot *slot = &pool->slots[i - 1U];
  unsigned long lu = READ_ONCE(slot->last_used);

  if ((!lu || time_after_eq(jiffies, lu + idle_j)) &&
      mutex_trylock(&slot->lock)) {
   bool shrunk = false;

   spin_lock(&pool->queue_lock);
   if (pool->active_slots == i &&
       (pool->scale_state != DTFS_SCALE_PROBE ||
        pool->permits_inuse == 0) &&
       pool->permits_inuse < pool->active_slots &&
       !dtfs_slot_has_waiters_locked(pool)) {
    pool->active_slots--;
    dtfs_slot_scale_reset_win_locked(pool, DTFS_SCALE_IDLE, 0);
    shrunk = true;
   }
   spin_unlock(&pool->queue_lock);
   if (shrunk) {
    dtfs_surplus_slot_release_locked(sbi, slot);
    atomic64_inc(&sbi->ev_slot_scale_downs);
   }
   mutex_unlock(&slot->lock);
  }
 }
}
static void dtfs_slot_watch_trim(struct dtfs_sb *sbi)
{
 dtfs_slot_watch_trim_pool(sbi, &sbi->ctrl_pool);
 if (sbi->data_slots)
  dtfs_slot_watch_trim_pool(sbi, sbi->data_slots);
}

static void dtfs_pool_watch_work(struct work_struct *work)
{
 struct dtfs_sb *sbi = container_of(to_delayed_work(work),
                                    struct dtfs_sb, pool_watch_work);
 unsigned long delay = msecs_to_jiffies(DTFS_POOL_WATCH_MS);
 u64 pool_floor = dtfs_pool_meta_floor() + dtfs_direct_floor() + (8ULL << 20);
 bool pool_tight;
 s64 used;

 if (READ_ONCE(sbi->stopping) || !sbi->budget)
  return;
 if (atomic_read(&sbi->budget->writer_leased) &&
     atomic64_read(&sbi->budget->dirty_bytes) <= 0 &&
     atomic64_read(&sbi->budget->wb_inflight_bytes) <= 0 &&
     time_after_eq(jiffies, READ_ONCE(sbi->budget->last_write_jiffies) + 5 * HZ)) {
  if (atomic_cmpxchg(&sbi->budget->writer_leased, 1, 0) == 1)
   atomic_dec(&dtfs_pool.active_writers);
 }
 dtfs_drain_sample(sbi);
 dtfs_slot_watch_trim(sbi);
 if (!sbi->transport_local)
  (void)dtfs_detect_link_mbps(true);
 /* G11 W4: arm the staging demotion window from the 500 ms tick so a
  * black-holed lane is detected even when every dirty-worker shard is
  * parked inside an inline send. */
 dtfs_stage_stall_demote(sbi);
 used = atomic64_read(&sbi->budget->used);
 pool_tight = dtfs_pool_available() <= pool_floor &&
              used > (s64)sbi->pool_reserve_total + (16LL << 20);
 if ((used >= 0 && (u64)used > sbi->cache_bytes / 100 * DTFS_POOL_HIGH_PCT) ||
     pool_tight) {
  long freed = dtfs_reclaim_clean(sbi->sb, false);
  bool meta_evicted = false;

  if (freed == 0 &&
      (atomic64_read(&sbi->budget->used) >
       (s64)(sbi->cache_bytes - sbi->cache_bytes / 16) ||
       dtfs_pool_available() <= pool_floor))
   meta_evicted = dtfs_meta_evict(sbi);
  used = atomic64_read(&sbi->budget->used);
  /* Squeeze on toward the low mark while eviction keeps making
   * progress; a -1 (another reclaimer holds the mutex) or a dry scan
   * just returns to the regular cadence. */
  if ((freed > 0 || meta_evicted) && used >= 0 &&
      ((u64)used > sbi->cache_bytes / 100 * DTFS_POOL_LOW_PCT ||
       dtfs_pool_available() <= pool_floor))
   delay = msecs_to_jiffies(50);
 }
 if (!READ_ONCE(sbi->stopping))
  queue_delayed_work(system_unbound_wq, &sbi->pool_watch_work, delay);
}
/* Teardown latch for the async directory prefetch: run BEFORE
 * generic_shutdown_super's dcache/inode sweep so an in-flight fill cannot
 * instantiate dentries or inodes on a dying superblock ("Busy inodes after
 * unmount"), and queued items cannot pin the parent dentry through
 * umount_check.  The per-item stop checks keep the wait bounded when the
 * server is unreachable. */
/* D4: bounded abandon of the umount-side dirty drain.  Both give-up sites
 * (the kill_sb barrier below and the flush_on_sync retry in ->sync_fs) end
 * here: log one distinct event, then mark the module UNSAFE so it pins
 * itself and rmmod reports EBUSY -- the abandoned pages must not outlive a
 * module that could be unloaded.  Fatal by design; reboot required. */
static void dtfs_umount_drain_giveup(struct dtfs_sb *sbi, const char *site,
                                     unsigned long started)
{
 unsigned int ms = jiffies_to_msecs(jiffies - started);

 dtfs_pressure_report(sbi, DTFS_PRESSURE_FSYNC, ms, 0);
 pr_warn("dtfs: %s drain giving up after %ums (%u dirty inodes tracked): abandoning dirty data, UNLOAD UNSAFE (module pinned; reboot required)\n",
         site, ms, sbi->dirty_count);
 dtfs_mark_unload_unsafe(sbi, site, 0);
}

/* R9 umount barrier (user directive 2026-11-12): live here, in our own
 * kill_sb, so the ordering does not depend on when (or whether) the VFS
 * shutdown path calls ->sync_fs.  Quiesce the writeback workers, drain
 * in-flight jobs, then sweep every inode with dirty pages until the page
 * cache is clean.  Cache-first mode makes fsync/close local, so this is
 * the one point where dirty data must reach the server.  D4: the wait is
 * bounded by umount_drain_ms (mount-tunable) -- a drained-out backend must
 * not hang the shutdown transaction; give-up marks UNSAFE and returns. */
static void dtfs_umount_barrier(struct super_block *sb)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 unsigned long op_start = jiffies;
 unsigned int drain_ms = READ_ONCE(sbi->umount_drain_ms);
 unsigned long deadline = jiffies + min_t(unsigned long,
                                          (unsigned long)DTFS_TIMEOUT,
                                          msecs_to_jiffies(drain_ms));
 /* Progress-aware liveness bound: extend the window while writeback frames
  * keep completing (a healthy but slow server), give up only when the
  * remaining dirty set stops making progress (dead/unreachable server).
  * D4: the hard cap is the tunable umount_drain_ms (default 90000, the
  * previous 3xDTFS_TIMEOUT worst case). */
 unsigned long hard_deadline = jiffies + msecs_to_jiffies(drain_ms);
 u64 last_frames = atomic64_read(&sbi->ev_wb_frames);
 int d;

 /* D4: frames submitted past this instant fail fast (see
  * dtfs_submit_frame), so the bound covers the flush itself and not just
  * the retry rounds. */
 WRITE_ONCE(sbi->drain_deadline, hard_deadline);

 WRITE_ONCE(sbi->dirty_dispatch_stop, true);
 if (sbi->dirty_workers_initialized) {
  for (d = 0; d < DTFS_DIRTY_WORKERS; d++)
   cancel_delayed_work_sync(&sbi->dirty_workers[d].work);
 }
 if (sbi->wb_wq)
  flush_workqueue(sbi->wb_wq);
 dtfs_stage_barrier_begin(sbi);
 for (;;) {
  /* G11 W2: staged bytes are older than every dirty page and must reach the
   * server inside this same bounded barrier; leftovers are discarded (and
   * counted) by dtfs_stage_stop() after the barrier gives up. */
  int ret = dtfs_stage_drain_all(sbi);

  if (!ret)
   ret = dtfs_flush_sb_inodes(sb);
  if (!ret)
   ret = dtfs_flush_dirty(sb, true);
  if (!ret && dtfs_dirty_pending(sb))
   ret = -EBUSY;
  if (!ret && atomic_read(&sbi->stage.fifo_count) > 0)
   ret = -EBUSY;
  if (!ret)
   break;
  if (!dtfs_wb_retryable(ret)) {
   dtfs_stage_barrier_end(sbi);
   WRITE_ONCE(sbi->drain_deadline, 0);
   return;
  }
  if (dtfs_journal_tripped_err(sbi)) {
   dtfs_umount_drain_giveup(sbi, "umount_journal_unreachable", op_start);
   dtfs_stage_barrier_end(sbi);
   WRITE_ONCE(sbi->drain_deadline, 0);
   return;
  }
  if (signal_pending(current)) {
   dtfs_stage_barrier_end(sbi);
   WRITE_ONCE(sbi->drain_deadline, 0);
   return;
  }
  /* A dead/unreachable server must not hang umount forever: the journal
    * and data barriers are bounded like the journal drain itself.  While
    * frames keep completing the bound renews (7 GiB dirty once needed 79 s
    * of two fully-spent windows); with no progress the single window stands. */
  if (time_after_eq(jiffies, deadline)) {
   u64 frames = atomic64_read(&sbi->ev_wb_frames);

   if (frames != last_frames && time_before(jiffies, hard_deadline)) {
    last_frames = frames;
    deadline = jiffies + DTFS_TIMEOUT / 2;
   } else {
    dtfs_umount_drain_giveup(sbi, "umount_drain_timeout", op_start);
    dtfs_stage_barrier_end(sbi);
    WRITE_ONCE(sbi->drain_deadline, 0);
    return;
   }
  }
  dtfs_pressure_maybe_report(sbi, DTFS_PRESSURE_FSYNC, op_start, 0);
  wait_event_interruptible_timeout(dtfs_pool.budget_wait, false,
                                   msecs_to_jiffies(20));
 }
 dtfs_stage_barrier_end(sbi);
 WRITE_ONCE(sbi->drain_deadline, 0);
 dtfs_pressure_note_wait(sbi, op_start);
}

/* P0-B: bounded, interruptible wait for every in-flight read request to
 * release its page reference. A signal or an unreachable server exits fast:
 * the caller must not wedge umount on the barrier, it must fall into the
 * unload-unsafe state (self-pin keeps the module loaded). */
static void dtfs_wait_read_inflight(struct dtfs_sb *sbi)
{
 unsigned long deadline = jiffies + 2 * DTFS_TIMEOUT;
 long left = 0;

 while (atomic_read(&sbi->read_inflight) > 0) {
  long remaining = (long)(deadline - jiffies);

  if (remaining <= 0) {
   dtfs_mark_unload_unsafe(sbi, "read_inflight", 0);
   return;
  }
  left = wait_event_interruptible_timeout(sbi->read_progress,
                                          atomic_read(&sbi->read_inflight) == 0,
                                          remaining);
  if (left < 0) { /* interrupted: fast-fail to unsafe, never wedge umount */
   if (atomic_read(&sbi->read_inflight) > 0)
    dtfs_mark_unload_unsafe(sbi, "read_inflight_signal", 0);
   return;
  }
 }
}

/* P0-B: close the dirty list and drop every tracking reference (idempotent;
 * called from kill_sb before kill_anon_super and as put_super's fallback for
 * the failed-mount path). After dirty_closed no new link can appear. */
static void dtfs_dirty_quiesce(struct dtfs_sb *sbi)
{
 struct dtfs_inode *di;
 struct list_head local;
 int d;

 WRITE_ONCE(sbi->dirty_dispatch_stop, true);
 if (sbi->dirty_workers_initialized) {
  for (d = 0; d < DTFS_DIRTY_WORKERS; d++)
   cancel_delayed_work_sync(&sbi->dirty_workers[d].work);
 }
 INIT_LIST_HEAD(&local);
 spin_lock(&sbi->dirty_lock);
 WRITE_ONCE(sbi->dirty_closed, true);
 list_splice_init(&sbi->dirty_inodes, &local);
 list_for_each_entry(di, &local, dirty_node)
  WRITE_ONCE(di->dirty_listed, false);
 sbi->dirty_count = 0;
 sbi->dirty_oldest_since = 0;
 spin_unlock(&sbi->dirty_lock);
 /* Every entry owns exactly one reference; dropped here. Eviction of an
  * entry that still carries dirty pages trips the A-side fuse (unsafe). */
 while (!list_empty(&local)) {
  di = list_first_entry(&local, struct dtfs_inode, dirty_node);
  list_del_init(&di->dirty_node);
  iput(&di->vfs);
 }
}

static void dtfs_kill_sb(struct super_block *sb)
{
 struct dtfs_sb *sbi = sb->s_fs_info;

 if (sbi) {
  /* Umount may run against a dead server: latch it first so every RPC
   * deadline is capped (dtfs_begin_until) and worker loops exit promptly.
   * Without this a dirty-worker run could sit in D state inside
   * cancel_delayed_work_sync far past the hung-task threshold. */
  WRITE_ONCE(sbi->umounting, true);
  wake_up_all(&sbi->journal_progress);
  /* The umount path must flush even in cache-first mode: sync_filesystem()
   * inside generic_shutdown_super observes this latch. */
  WRITE_ONCE(sbi->flush_on_sync, true);
  /* P0: an asynchronous epoch sweep owns page-cache truncation now; stop it
    * before the barrier so it cannot truncate a mapping mid-teardown. */
  cancel_delayed_work_sync(&sbi->epoch_sweep_work);
  if (sbi->coherence_inval_initialized)
   cancel_work_sync(&sbi->coherence_inval_work);
  if (sbi->local_coh_initialized)
   cancel_work_sync(&sbi->local_coh_work);
  if (sbi->meta_trim_initialized)
   cancel_delayed_work_sync(&sbi->meta_trim_work);
  /* Umount is the reliable sync point: the metadata journal drains into the
   * server first (CREATE before the data that references the ino), then the
   * existing data barrier flushes pages. */
  if (sbi->journal_initialized)
   dtfs_journal_sync(sbi);
  if (sb->s_root)
   dtfs_umount_barrier(sb);
  /* v0.2 split data channel: flush any metadata journal records produced
   * during dirty writeback, then drain dtfs-clientd to BOS + CommitDataBatch
   * BEFORE marking sbi->stopping and sending ENDMOUNT. */
  if (sbi->has_data_channel) {
   if (sbi->journal_initialized)
    (void)dtfs_journal_sync(sbi);
   (void)dtfs_data_barrier(sbi, 0, DTFS_BARRIER_FLUSH, 0);
  }
  if (sbi->rdp_initialized) {
   WRITE_ONCE(sbi->rdp_stop, true);
   cancel_work_sync(&sbi->rdp_work);
   dtfs_rdp_drain(sbi);
  }
  if (sbi->prefetch_initialized) {
   /* Latch first, then wait for the in-flight chunk: the worker must not
    * apply dentries/pages on a dying superblock. */
   WRITE_ONCE(sbi->prefetch_stop, true);
   cancel_work_sync(&sbi->prefetch_work);
   dtfs_prefetch_meta_done(sbi);
  }
  /* P0-B ordering: stop new reads, drain in-flight requests and wait for
   * every page reference to be returned BEFORE kill_anon_super truncates the
   * page cache. The old order left the read workers running through inode
   * eviction (the S1/P0 enablement window). */
  WRITE_ONCE(sbi->stopping, true);
  if (sbi->read_workers_initialized) {
   int r;
   for (r = 0; r < DTFS_READ_WORKERS_MAX; r++)
    cancel_work_sync(&sbi->read_workers[r].work);
   dtfs_read_queue_drain(sbi, -ESHUTDOWN);
   dtfs_wait_read_inflight(sbi);
  }
  /* G11 W2: whatever the bounded barrier could not upload is discarded
   * (counted) -- staging is volatile and never replayed across mounts.
   * Runs after the read workers are quiesced so dropping the entries'
   * inode references cannot race an in-flight staged serve. */
  dtfs_stage_stop(sbi);
  dtfs_dirty_quiesce(sbi);
  if (atomic_read(&dtfs_unload_unsafe) ||
      atomic64_read(&sbi->ev_dirty_noigrab) ||
      atomic64_read(&sbi->ev_dirty_closed))
   pr_warn("dtfs: teardown mount_id=%llu unsafe=%d dirty_noigrab=%lld dirty_closed=%lld read_inflight=%d\n",
           sbi->mount_id, atomic_read(&dtfs_unload_unsafe),
           atomic64_read(&sbi->ev_dirty_noigrab),
           atomic64_read(&sbi->ev_dirty_closed),
           atomic_read(&sbi->read_inflight));
 }
 kill_anon_super(sb);
}
static void dtfs_slot_pool_release_surplus(struct dtfs_sb *sbi,
                                           struct dtfs_slot_pool *pool)
{
 unsigned int i;

 if (!pool || !pool->slots)
  return;
 for (i = max_t(unsigned int, pool->min_slots, 1U); i < pool->slots_count; i++)
  dtfs_surplus_slot_release_locked(sbi, &pool->slots[i]);
}
static void dtfs_slot_pool_teardown(struct dtfs_sb *sbi,
                                    struct dtfs_slot_pool *pool)
{
 unsigned int i;

 if (!pool || !pool->slots)
  return;
 /* Best effort one deadline; lease expiry reaps handles after disconnected unmount. */
 for (i = 0; i < pool->slots_count; i++) {
  size_t ignored;

  if (!pool->slots[i].socket)
   continue;
  mutex_lock(&pool->slots[i].lock);
  pool->slots[i].deadline = jiffies + (pool->is_data ? 5 * HZ : DTFS_TIMEOUT);
  dtfs_exchange(sbi, &pool->slots[i], DTFS_ENDMOUNT, 0, 0, 0, 0, 0, 0, &ignored);
  mutex_unlock(&pool->slots[i].lock);
  break;
 }
 for (i = 0; i < pool->slots_count; i++) {
  dtfs_disconnect(&pool->slots[i]);
  kvfree(pool->slots[i].buffer);
  pool->slots[i].buffer = NULL;
 }
 kfree(pool->slots);
 pool->slots = NULL;
}
static void dtfs_put_super(struct super_block *sb)
{
 struct dtfs_sb *sbi = DTFS_SB(sb);
 if (!sbi)
  return;
 mutex_lock(&dtfs_mounts_lock);
 if (!list_empty(&sbi->mount_node))
  list_del_init(&sbi->mount_node);
 mutex_unlock(&dtfs_mounts_lock);
 dtfs_sysfs_mount_unregister(sbi);
 debugfs_remove_recursive(sbi->dbg_dir); /* NULL-safe */
 sbi->dbg_dir = NULL;
 if (sbi->proc_limits) {
  remove_proc_entry("limits", sbi->proc_dir);
  sbi->proc_limits = NULL;
 }
 if (sbi->proc_acl) {
  remove_proc_entry("acl", sbi->proc_dir);
  sbi->proc_acl = NULL;
 }
 if (sbi->proc_coherence) {
  remove_proc_entry("coherence", sbi->proc_dir);
  sbi->proc_coherence = NULL;
 }
 if (sbi->proc_dir) {
  proc_remove(sbi->proc_dir);
  sbi->proc_dir = NULL;
 }
 if (sbi->coherence_inval_initialized)
  cancel_work_sync(&sbi->coherence_inval_work);
 if (sbi->local_coh_initialized)
  cancel_work_sync(&sbi->local_coh_work);
 if (sbi->meta_trim_initialized)
  cancel_delayed_work_sync(&sbi->meta_trim_work);
 if(sbi->lease_work_initialized)cancel_delayed_work_sync(&sbi->lease_work);
 if (sbi->pool_watch_initialized)
  cancel_delayed_work_sync(&sbi->pool_watch_work);
 /* G11 W2 fallback for the failed-mount path (kill_sb not run): release
  * staged entries and the staging directory.  Idempotent. */
 dtfs_stage_stop(sbi);
 if (sbi->journal_initialized) {
  struct dtfs_journal_rec *jrec, *jtmp;

  LIST_HEAD(gone);

  spin_lock(&sbi->journal_lock);
  WRITE_ONCE(sbi->journal_initialized, false);
  list_splice_init(&sbi->journal_queue, &gone);
  sbi->journal_queued = 0;
  atomic64_set(&sbi->journal_bytes, 0);
  spin_unlock(&sbi->journal_lock);
  cancel_delayed_work_sync(&sbi->journal_work);
  list_for_each_entry_safe(jrec, jtmp, &gone, node) {
   list_del(&jrec->node);
   if (jrec->budget_charge)
    dtfs_unreserve(sbi, jrec->budget_charge);
   kvfree(jrec);
  }
 }
 WRITE_ONCE(sbi->dirty_dispatch_stop, true);
 if (sbi->dirty_workers_initialized) {
  int d;
  for (d = 0; d < DTFS_DIRTY_WORKERS; d++)
   cancel_delayed_work_sync(&sbi->dirty_workers[d].work);
 }
 if (sbi->wb_wq) {
  drain_workqueue(sbi->wb_wq);
  destroy_workqueue(sbi->wb_wq);
  sbi->wb_wq = NULL;
 }
 /* Umount/syncfs must not silently drop acknowledged dirty data: flush
  * everything still tracked (bounded, so a dead server cannot hang umount),
  * then let eviction queue its CLOSEs, then deliver those CLOSEs. */
 if (sb->s_root) {
  unsigned long deadline = jiffies + DTFS_TIMEOUT;
  while (dtfs_flush_dirty(sb, true) || dtfs_dirty_pending(sb)) {
   if (dtfs_journal_tripped_err(sbi) ||
       time_after_eq(jiffies, deadline) || signal_pending(current))
    break;
   schedule_timeout_interruptible(msecs_to_jiffies(20));
  }
 }
 /* Dirty-inode list entries own one inode reference each; drop them before
  * the transport goes away so eviction cannot outlive the mount.
  * P0-B: kill_sb already quiesced the list on the normal path; this is the
  * idempotent fallback for failed mounts. */
 dtfs_dirty_quiesce(sbi);
 /* P0 fallback: stop any epoch sweep not cancelled by kill_sb. */
 cancel_delayed_work_sync(&sbi->epoch_sweep_work);
 /* Last chance to hand CLOSE requests to the server.  D5: parked closes
  * are force-delivered first (their frames die with the mount). */
 cancel_delayed_work_sync(&sbi->close_timeout_work);
 dtfs_fh_track_flush_deferred(sbi);
 if (sbi->close_work_initialized)
  cancel_work_sync(&sbi->close_work);
 dtfs_close_queue_drain(sbi, jiffies + DTFS_TIMEOUT);
 if (sbi->discard_work_initialized) {
  cancel_work_sync(&sbi->discard_work);
  dtfs_discard_queue_drain(sbi, !READ_ONCE(sbi->stopping));
 }
 /* Write through any local setattr changes before the server connection
  * goes away; a remount must observe them (attr_sync design comment). */
 dtfs_attr_sync_flush(sbi);
 if (sbi->rdp_initialized) {
  cancel_work_sync(&sbi->rdp_work);
  dtfs_rdp_drain(sbi);
 }
 WRITE_ONCE(sbi->stopping, true);
 if (sbi->close_work_initialized)
  cancel_work_sync(&sbi->close_work);
 dtfs_close_queue_drain(sbi, jiffies);
 if (sbi->discard_work_initialized) {
  cancel_work_sync(&sbi->discard_work);
  dtfs_discard_queue_drain(sbi, false);
 }
 if (sbi->journal_wq) {
  cancel_delayed_work_sync(&sbi->journal_work);
  drain_workqueue(sbi->journal_wq);
  destroy_workqueue(sbi->journal_wq);
  sbi->journal_wq = NULL;
 }
 if (sbi->lookup_initialized) {
  cancel_work_sync(&sbi->lookup_worker.work);
  dtfs_lookup_queue_drain(sbi, -ESHUTDOWN);
 }
 if (sbi->read_workers_initialized) {
  int r;
  for (r = 0; r < DTFS_READ_WORKERS_MAX; r++)
   cancel_work_sync(&sbi->read_workers[r].work);
  dtfs_read_queue_drain(sbi, -ESHUTDOWN);
 }
 /* Inode frees are RCU callbacks (s_op->free_inode): evict_inodes() queued
  * them before put_super ran, and the dirty-list iputs above may have queued
  * more.  Drain them before the pool shares are returned and the sbi/budget
  * are torn down.  dtfs_free_inode itself only touches the inode's refcounted
  * budget and the module-static pool (the old s_fs_info dereference was the
  * sixth-wedge NULL-deref in softirq); the barrier makes the ordering
  * explicit for this and any future callback. */
 rcu_barrier();
 /* Release any dynamically charged surplus slots [min_slots..slots_count)
  * before checking residual budget; base slots stay alive for ENDMOUNT. */
 dtfs_slot_pool_release_surplus(sbi, &sbi->ctrl_pool);
 if (sbi->data_slots)
  dtfs_slot_pool_release_surplus(sbi, sbi->data_slots);
 /* Every writeback frame is finished by now; drop the content cache. */
 /* A20: leave the node pool and hand every reserved byte back.  All page and
  * inode charges were released by eviction before put_super; anything left is
  * a leak and is reported (and still returned) so the node pool cannot stay
  * permanently reduced after an unmount. */
 if (sbi->pool_joined) {
  s64 residual;
  mutex_lock(&dtfs_pool.dedup_lock);
  dtfs_pool.dedup_cap -= min_t(u64, sbi->dedup_budget, dtfs_pool.dedup_cap);
  mutex_unlock(&dtfs_pool.dedup_lock);
  mutex_lock(&dtfs_pool.rcache_lock);
  dtfs_pool.rcache_cap -= min_t(u64, sbi->rcache_budget, dtfs_pool.rcache_cap);
  mutex_unlock(&dtfs_pool.rcache_lock);
  dtfs_unreserve(sbi, sbi->pool_reserve_total);
  if (atomic_xchg(&sbi->budget->writer_leased, 0) == 1)
   atomic_dec(&dtfs_pool.active_writers);
  residual = atomic64_read(&sbi->budget->used);
  if (residual) {
   pr_warn("dtfs: mount_id=%llu residual budget %lld at unmount; returning it to the node pool\n",
           sbi->mount_id, residual);
   atomic64_set(&sbi->budget->used, 0);
   dtfs_pool_release(residual);
  }
  {
   s64 rdirty = atomic64_xchg(&sbi->budget->dirty_bytes, 0);
   s64 rinflight = atomic64_xchg(&sbi->budget->wb_inflight_bytes, 0);

   if (rdirty > 0) {
    pr_warn("dtfs: mount_id=%llu residual dirty_bytes %lld at unmount; clearing from node pool\n",
            sbi->mount_id, rdirty);
    dtfs_atomic64_clamp_sub(&dtfs_pool.dirty_bytes, (u64)rdirty, true);
    if (wq_has_sleeper(&dtfs_pool.budget_wait))
     wake_up_all(&dtfs_pool.budget_wait);
   }
   if (rinflight > 0)
    dtfs_atomic64_clamp_sub(&dtfs_pool.wb_inflight_bytes, (u64)rinflight, false);
  }
 }
 {
  bool last = false, pin_released = false;
  int refcnt_before;

  mutex_lock(&dtfs_pool.lock);
  refcnt_before = module_refcount(THIS_MODULE);
  if (!list_empty(&sbi->pool_node)) {
   list_del_init(&sbi->pool_node);
   if (--dtfs_pool.mount_count == 0) {
    last = true;
    /* P0-B: return the self-pin only when this load never observed an
     * unload-unsafe state. Otherwise keep it: rmmod must fail (EBUSY) so
     * dtfs_aops stays mapped for any leaked page; reboot to clear. */
    if (dtfs_module_pinned) {
     if (atomic_read(&dtfs_unload_unsafe))
      pr_err("dtfs: UNLOAD UNSAFE: keeping the module pinned; rmmod will fail until reboot\n");
     else {
      dtfs_module_pinned = false;
      module_put(THIS_MODULE);
      pin_released = true;
     }
    }
   }
  }
  mutex_unlock(&dtfs_pool.lock);
  if (sbi->cache_disk_joined) {
   sbi->cache_disk_joined = false;
   atomic_dec(&dtfs_pool.disk.active);
  }
  /* Node-level tiers are dropped outside the pool lock: the disk store
   * deletes files (IO) and must never stall a concurrent mount. */
  if (last) {
   dtfs_pool_trim_idle();
   dtfs_disk_store_idle();
  }
  /* W9 teardown diagnostic: name the inodes still holding a reference at
   * the end of kill_sb (the VFS "Busy inodes" warning counts them after
   * put_super returns).  Bounded to eight lines. */
  {
   struct inode *binode;
   int shown = 0;

   spin_lock(&sb->s_inode_list_lock);
   list_for_each_entry(binode, &sb->s_inodes, i_sb_list) {
    if (shown++ >= 8)
     break;
    {
     unsigned long sidx;
     struct dtfs_stage_ent *sent;
     int scount = 0, sinflight = 0;

     spin_lock(&sbi->stage.lock);
     xa_for_each(&DTFS_I(binode)->stage_pages, sidx, sent) {
      scount++;
      if (sent && sent->inflight)
       sinflight++;
     }
     spin_unlock(&sbi->stage.lock);
     pr_warn("dtfs: BUSYINO ino=%lu icount=%d nlink=%u mode=%o size=%lld open_refs=%d listed=%d wb_fh=%llu pin_fh=%llu read_fh=%llu stage_ents=%d stage_inflight=%d di_stage_inflight=%d\n",
             binode->i_ino, atomic_read(&binode->i_count),
             binode->i_nlink, binode->i_mode,
             (long long)i_size_read(binode),
             atomic_read(&DTFS_I(binode)->open_refs),
             DTFS_I(binode)->dirty_listed,
             (unsigned long long)DTFS_I(binode)->wb_fh,
             (unsigned long long)DTFS_I(binode)->pin_fh,
             (unsigned long long)DTFS_I(binode)->read_fh,
             scount, sinflight,
             atomic_read(&DTFS_I(binode)->stage_inflight));
    }
   }
   spin_unlock(&sb->s_inode_list_lock);
   if (shown)
    pr_warn("dtfs: BUSYINO total=%d mount_id=%llu\n", shown, sbi->mount_id);
  }
  /* W9 teardown diagnostic.  refcnt still includes the VFS super_block's
   * fs_type reference (get_filesystem() in sget_fc), which
   * deactivate_locked_super() drops only after kill_sb() returns -- i.e.
   * after this line and after put_filesystem().  A clean last unmount
   * therefore ends with refcnt == 1 here and by the time umount(2) returns
   * the count is 0, so an immediate rmmod works.  Anything above 1 with
   * mounts_left == 0 and pinned == 0 is a real extra holder (an unmount
   * still in flight in deactivate_locked_super -- lazy unmount, a live
   * open file/cwd of a lazily detached mount -- or a non-filesystem
   * reference); refcnt_before shows how much this call itself released. */
  if (last && !pin_released && refcnt_before > 0)
   pr_warn("dtfs: put_super mount_id=%llu mounts_left=%d pinned=%d unsafe=%d refcnt_before=%d refcnt=%d (self-pin not held by this call)\n",
           sbi->mount_id, dtfs_pool.mount_count,
           dtfs_module_pinned ? 1 : 0,
           atomic_read(&dtfs_unload_unsafe) ? 1 : 0,
           refcnt_before, module_refcount(THIS_MODULE));
  else
   pr_info("dtfs: put_super mount_id=%llu mounts_left=%d pinned=%d unsafe=%d pin_released=%d refcnt_before=%d refcnt=%d (clean=1, sb ref drops after kill_sb)\n",
           sbi->mount_id, dtfs_pool.mount_count,
           dtfs_module_pinned ? 1 : 0,
           atomic_read(&dtfs_unload_unsafe) ? 1 : 0, pin_released ? 1 : 0,
           refcnt_before, module_refcount(THIS_MODULE));
 }
 /* Tear down the split data channel FIRST (ENDMOUNT -> disconnect -> free),
  * then the control channel, leaving zero leaked sockets or buffers. */
 if (sbi->data_slots) {
  dtfs_slot_pool_teardown(sbi, sbi->data_slots);
  kfree(sbi->data_slots);
  sbi->data_slots = NULL;
 }
 dtfs_slot_pool_teardown(sbi, &sbi->ctrl_pool);
 dtfs_local_teardown(sbi);
 xa_destroy(&sbi->live_inodes);
 {
  struct dtfs_acl_table *old_acl = rcu_dereference_raw(sbi->acl_table);

  RCU_INIT_POINTER(sbi->acl_table, NULL);
  kvfree(old_acl);
 }
 kfree(sbi->cache_disk_path);
 sbi->cache_disk_path = NULL;
 if (sbi->token) {
  memzero_explicit(sbi->token, DTFS_MAX_TOKEN + 1);
  kfree(sbi->token);
 }
 free_percpu(sbi->hot);
 if(sbi->budget)dtfs_budget_put(sbi->budget);
 kfree(sbi);
 sb->s_fs_info = NULL;
}
/* NFS-style file handles: FILEID_INO64_GEN layout (u64 ino + u32 gen, the
 * standard 3-dword form).  FILEID_INO32_GEN is NOT sufficient: with a
 * LOCAL_META (exclusive-claim) mount the client allocates inodes from
 * server-issued ino leases based at 2^40, so lower_32_bits() truncated every
 * handle -- overlay's index/origin decode then missed the lower inode
 * (split merged st_ino for hardlinks) and open_by_handle_at answered ESTALE
 * (B03 gate).  The type constant is local because the pinned 5.15 headers
 * predate the enum name; the value is the frozen standard one.  Overlayfs
 * only round-trips the type through ovl_fh, and ovl_can_decode_fh() already
 * reports the non-default encoding this filesystem had. */
#define DTFS_FH_TYPE 0x81
#define DTFS_FH_DWORDS 3
/* Handle bytes are an opaque, CPU-order image of {u64 ino; u32 gen}: the
 * fh buffer is only 4-byte aligned, so the layout is written explicitly
 * instead of through struct fid (unaligned u64 stores, strict-alias and
 * 32-bit alignment arches). */
static int dtfs_encode_fh(struct inode *inode, u32 *fh, int *max_len,
 struct inode *parent)
{
 u64 ino = inode->i_ino;
 u32 gen = inode->i_generation;
 if (*max_len < DTFS_FH_DWORDS) {
  *max_len = DTFS_FH_DWORDS;
  return 255;
 }
 memcpy(fh, &ino, sizeof(ino));
 memcpy((u8 *)fh + sizeof(ino), &gen, sizeof(gen));
 *max_len = DTFS_FH_DWORDS;
 return DTFS_FH_TYPE;
}
/* Decode a handle back to an inode:
 *  - a live inode resolves from the inode cache (overlay decodes the lower
 *    origin fh on every index lookup, and open_by_handle_at usually runs on
 *    a just-created file; this keeps both off the RPC path);
 *  - an inode that is not cached may still exist only in the local metadata
 *    journal (client-owned ino lease, exclusive claim): flush the journal,
 *    then stat it on the server by ino and instantiate through the same
 *    dtfs_iget() path as every other lookup;
 *  - a generation mismatch or a missing ino is ESTALE.
 * FILEID_INO32_GEN handles written by earlier kernels are still accepted
 * for the server-allocation ino range they were able to represent. */
static struct dentry *dtfs_fh_to_dentry(struct super_block *sb, struct fid *fid,
 int fh_len, int fh_type)
{
 u8 response[sizeof(struct dtfs_stat)+sizeof(__be64)];
 struct dtfs_stat *stat=(struct dtfs_stat *)response;
 struct inode *inode;
 u64 ino;
 u32 gen;
 size_t len;
 int ret;
 if (fh_type == DTFS_FH_TYPE) {
  if (fh_len < DTFS_FH_DWORDS)
   return ERR_PTR(-EINVAL);
  memcpy(&ino, fid->raw, sizeof(ino));
  memcpy(&gen, (const u8 *)fid->raw + sizeof(ino), sizeof(gen));
 } else if (fh_type == FILEID_INO32_GEN) {
  if (fh_len < 2)
   return ERR_PTR(-EINVAL);
  ino = fid->raw[0];
  gen = fid->raw[1];
 } else {
  return ERR_PTR(-EINVAL);
 }
 inode = ilookup(sb, ino);
 if (inode) {
  if (inode->i_generation != gen) {
   iput(inode);
   return ERR_PTR(-ESTALE);
  }
  return d_obtain_alias(inode);
 }
 /* Not cached: a client-owned inode that has not reached the server yet
  * must be journaled first, or GETATTR by ino answers ENOENT. */
 if (dtfs_journal_ok(DTFS_SB(sb)))
  dtfs_journal_sync(DTFS_SB(sb));
 {
  u64 pending_size = 0, pending_flags = 0;

  if (DTFS_SB(sb)->has_data_channel) {
   ret = dtfs_data_pending_size(DTFS_SB(sb), ino, &pending_size, &pending_flags);
   if (ret)
    return ERR_PTR(ret);
  }
  ret = dtfs_rpc(sb, DTFS_GETATTR, ino, 0, 0, 0, 1,
                 NULL, 0, response, sizeof(response), &len);
  if (ret == -ENOENT)
   return ERR_PTR(-ESTALE);
  if (ret)
   return ERR_PTR(ret);
  if (len != sizeof(response) || be64_to_cpu(stat->ino) != ino)
   return ERR_PTR(-EPROTO);
  if (be32_to_cpu(stat->kind) == 1 &&
      pending_size > be64_to_cpu(stat->size))
   stat->size = cpu_to_be64(pending_size);
  inode = dtfs_iget_pending(sb, stat, pending_size > 0);
 }
 if (IS_ERR(inode))
  return ERR_CAST(inode);
 if (inode->i_generation != gen) {
  iput(inode);
  return ERR_PTR(-ESTALE);
 }
 return d_obtain_alias(inode);
}
static const struct export_operations dtfs_export_ops = {
 .encode_fh = dtfs_encode_fh,
 .fh_to_dentry = dtfs_fh_to_dentry,
};
static const struct super_operations dtfs_super_ops = {
 .alloc_inode = dtfs_alloc_inode, .free_inode = dtfs_free_inode,
 .evict_inode = dtfs_evict_inode, .drop_inode=generic_delete_inode, .statfs = dtfs_statfs,
 .sync_fs = dtfs_sync_fs, .put_super = dtfs_put_super,
 .remount_fs = dtfs_remount,
 .show_options = dtfs_show_options,
};
static int dtfs_load_token(struct dtfs_sb *sbi, int token_fd)
{
 struct file *file;
 loff_t pos = 0;
 ssize_t len;
 file = fget(token_fd);
 if (!file)
  return -EBADF;
 if (!S_ISREG(file_inode(file)->i_mode) || !(file->f_mode & FMODE_READ)) {
  fput(file);
  return -EINVAL;
 }
 sbi->token = kmalloc(DTFS_MAX_TOKEN + 1, GFP_KERNEL | __GFP_NORETRY);
 if (!sbi->token) {
  fput(file);
  return -ENOMEM;
 }
 len = kernel_read(file, sbi->token, DTFS_MAX_TOKEN + 1, &pos);
 fput(file);
 if (len <= 0 || len > DTFS_MAX_TOKEN)
  return len < 0 ? len : -E2BIG;
 while (len && (sbi->token[len-1] == '\n' || sbi->token[len-1] == '\r'))
  len--;
 if (!len || memchr(sbi->token, '\0', len))
  return -EINVAL;
 sbi->token_len = len;
 return 0;
}
/* Absolute bytes, or "N%" of the node's total RAM. */
static int dtfs_parse_mem_size(const char *value, u64 *out)
{
 size_t n = strlen(value);
 char number[16];
 unsigned int pct;
 int ret;
 if (n && value[n - 1] == '%') {
  if (n - 1 == 0 || n - 1 >= sizeof(number))
   return -EINVAL;
  memcpy(number, value, n - 1);
  number[n - 1] = 0;
  ret = kstrtouint(number, 10, &pct);
  if (ret || !pct || pct > 100)
   return -EINVAL;
  *out = (u64)totalram_pages() * PAGE_SIZE / 100 * pct;
  return 0;
 }
 return kstrtou64(value, 10, out);
}
static u64 dtfs_transport_fixed(unsigned int slots, u64 sock, u64 frame)
{
 u64 fixed;
 fixed=sizeof(struct dtfs_sb)+sizeof(struct dtfs_budget)+(u64)slots*(sizeof(struct dtfs_slot)+frame+2ULL*sock+DTFS_SOCK_OVERHEAD)+DTFS_MAX_TOKEN+1+PAGE_SIZE+(64ULL<<10);
 fixed += sizeof(struct dtfs_inode) + PAGE_SIZE;
 return fixed;
}
static u64 dtfs_mount_fixed_cost(unsigned int slots, unsigned int min_slots,
                                 u64 sock, u64 wb_frame, bool has_data)
{
 u64 ctrl_frame = has_data ? DTFS_MAX_PAYLOAD : wb_frame;
 u64 surplus_desc = (u64)(slots > min_slots ? slots - min_slots : 0U) *
                    sizeof(struct dtfs_slot);
 u64 fixed = dtfs_transport_fixed(min_slots, sock, ctrl_frame) + surplus_desc;

 if (has_data) {
  fixed += sizeof(struct dtfs_slot_pool) +
           (u64)min_slots * (sizeof(struct dtfs_slot) + wb_frame +
                             2ULL * sock + DTFS_SOCK_OVERHEAD) +
           surplus_desc;
 }
 return fixed;
}
/* Deterministic f_fsid for report_fstype= mounts: endpoint + claimed root.
 * Stable across remounts of the same server/root so container tooling sees a
 * consistent filesystem identity. */
static u64 dtfs_report_fsid(struct dtfs_sb *sbi, u64 root)
{
 u64 h = 0xcbf29ce484222325ULL;
 h = (h ^ be32_to_cpu(sbi->address.sin_addr.s_addr)) * 0x100000001b3ULL;
 h = (h ^ be16_to_cpu(sbi->address.sin_port)) * 0x100000001b3ULL;
 h = (h ^ root) * 0x100000001b3ULL;
 return h ? h : 1;
}
static int dtfs_parse_options(struct dtfs_sb *sbi, void *data)
{
 char *options, *cursor, *part, *value;
 bool have_addr = false, have_token = false;
 bool have_data_addr = false, have_data_port = false, has_data = false;
 __be32 data_addr = 0;
 unsigned int data_port = 0;
 int token_fd = -1, ret = 0;
 unsigned int port = 0, slots = 32, min_slots = 1, dirty_age = DTFS_DIRTY_AGE_MS_DEFAULT;
 unsigned int umount_drain = 0;
 DECLARE_BITMAP(seen, 64);
 unsigned int option, exclusive = 0, local_meta = 0;
 bool transport_local = false, sha256_raw = false;
 u64 max_dirty_bytes = 0, max_inflight_bytes = 0;
 u32 dirty_admit_ms = DTFS_DIRTY_ADMIT_MS_DEFAULT;
 u32 max_inflight_rpcs = 0;
 u64 max_cached_inodes = DTFS_MAX_CACHED_INODES_DEFAULT;
 u64 max_cached_dentries = DTFS_MAX_CACHED_DENTRIES_DEFAULT;
 u32 max_open_files = DTFS_MAX_OPEN_FILES_DEFAULT;
 u64 read_iops = 0, write_iops = 0, meta_iops = 0;
 u64 read_bytes_per_sec = 0, write_bytes_per_sec = 0;
 u64 quota_bytes = 0, quota_inodes = 0;
 u32 acl_mode = DTFS_ACL_MODE_OFF, acl_default = DTFS_ACL_EFFECT_ALLOW;
 u64 fixed;
 u64 page_floor;
 u64 cap = 0, dedup = 0, rcache = U64_MAX, root = 1;
 u64 read_bps=U64_MAX, write_bps=U64_MAX;
 bool fsync_memory = false;
 bool meta_batch_off = false;
 u64 sock = DTFS_SOCK_BUF_DEFAULT;
 u64 report_fstype = 0;
 unsigned int slots_given = slots;
 u64 sock_given = sock;
 bool have_cap = false, have_dedup = false;
 u64 cdisk_bytes = dtfs_cache_disk_bytes;
 unsigned int cdisk_percent = dtfs_cache_disk_percent;
 bool cdisk_verify = true;
 bool cdisk_path_given = false, cdisk_bytes_given = false;
 bool cdisk_percent_given = false, cdisk_verify_given = false;
 /* G11 W2: cache_disk_dirty=on|off or cache_disk_dirty_bytes=N (0 = off). */
 u64 cdisk_dirty_bytes = 0;
 bool cdisk_dirty_given = false, cdisk_dirty_bytes_given = false;
 unsigned int pf_enabled = 1, pf_wait_ms = DTFS_PREFETCH_WAIT_MS_DEFAULT;
 u64 pf_blob = DTFS_PREFETCH_MAX_BLOB_BYTES;
 unsigned int statfs_usage = DTFS_STATFS_USAGE_MOUNT_ROOT;
 /* W2 write-frame geometry: mount override of the module default, clamped
  * (the sysfs module default may be clamped silently; an explicit mount
  * option out of range is a mount error). */
 unsigned int wb_frame = clamp_t(unsigned int,
                                 READ_ONCE(dtfs_writeback_frame_bytes),
                                 DTFS_MAX_PAYLOAD, DTFS_WRITE_FRAME_MAX);
 bool wb_frame_given = false;
 if (!data)
  return -EINVAL;
 bitmap_zero(seen, 64);
 options = kstrdup(data, GFP_KERNEL);
 if (!options)
  return -ENOMEM;
 cursor = options;
 while ((part = strsep(&cursor, ",")) != NULL) {
  if (!*part)
   continue;
  value = strchr(part, '=');
  if (!value) { ret = -EINVAL; break; }
  *value++ = 0;
  if(!strcmp(part,"addr"))option=0; else if(!strcmp(part,"port"))option=1;
  else if(!strcmp(part,"token_fd"))option=2; else if(!strcmp(part,"cache_bytes"))option=3;
  else if(!strcmp(part,"rpc_slots"))option=4; else if(!strcmp(part,"root_ino"))option=5;
  else if(!strcmp(part,"read_bps"))option=6; else if(!strcmp(part,"write_bps"))option=7;
  else if(!strcmp(part,"exclusive"))option=8; else if(!strcmp(part,"sock_buf_bytes"))option=9;
  else if(!strcmp(part,"dirty_age_ms"))option=10;
  else if(!strcmp(part,"mem_budget"))option=11;
  else if(!strcmp(part,"dedup_bytes"))option=12;
  else if(!strcmp(part,"fsync"))option=13;
  else if(!strcmp(part,"rcache_bytes"))option=14;
  else if(!strcmp(part,"report_fstype"))option=32;
  else if(!strcmp(part,"cache_disk_path"))option=15;
  else if(!strcmp(part,"cache_disk_bytes"))option=16;
  else if(!strcmp(part,"cache_disk_percent"))option=17;
  else if(!strcmp(part,"cache_disk_verify"))option=18;
  else if(!strcmp(part,"cache_disk_dirty"))option=26;
  else if(!strcmp(part,"cache_disk_dirty_bytes"))option=27;
  else if(!strcmp(part,"prefetch"))option=19;
  else if(!strcmp(part,"prefetch_wait_ms"))option=20;
  else if(!strcmp(part,"prefetch_max_blob_bytes"))option=21;
  else if(!strcmp(part,"meta_batch"))option=22;
  else if(!strcmp(part,"umount_drain_ms"))option=23;
  else if(!strcmp(part,"statfs_usage"))option=24;
  else if(!strcmp(part,"local_meta"))option=25;
  else if(!strcmp(part,"writeback_frame_bytes"))option=28;
  else if(!strcmp(part,"min_slots"))option=29;
  else if(!strcmp(part,"data_addr"))option=30;
  else if(!strcmp(part,"data_port"))option=31;
  else if(!strcmp(part,"transport"))option=33;
  else if(!strcmp(part,"max_dirty_bytes"))option=34;
  else if(!strcmp(part,"dirty_admit_ms"))option=35;
  else if(!strcmp(part,"max_inflight_rpcs"))option=36;
  else if(!strcmp(part,"max_inflight_bytes"))option=37;
  else if(!strcmp(part,"max_cached_inodes"))option=38;
  else if(!strcmp(part,"max_cached_dentries"))option=39;
  else if(!strcmp(part,"max_open_files"))option=40;
  else if(!strcmp(part,"read_iops"))option=41;
  else if(!strcmp(part,"write_iops"))option=42;
  else if(!strcmp(part,"meta_iops"))option=43;
  else if(!strcmp(part,"read_bytes_per_sec"))option=44;
  else if(!strcmp(part,"write_bytes_per_sec"))option=45;
  else if(!strcmp(part,"quota_bytes"))option=46;
  else if(!strcmp(part,"quota_inodes"))option=47;
  else if(!strcmp(part,"acl_mode"))option=48;
  else if(!strcmp(part,"acl_default"))option=49;
  else if(!strcmp(part,"sha256_fmt"))option=50;
  else{ret=-EINVAL;break;}
  if (test_and_set_bit(option, seen)) { ret = -EINVAL; break; }
  if (!strcmp(part, "addr")) {
   if (have_addr || !in4_pton(value, -1, (u8 *)&sbi->address.sin_addr.s_addr, -1, NULL)) {ret=-EINVAL;break;}
   have_addr = true;
  } else if (!strcmp(part, "port")) {
   ret = kstrtouint(value, 10, &port);
  } else if (!strcmp(part, "data_addr")) {
   if (have_data_addr || !in4_pton(value, -1, (u8 *)&data_addr, -1, NULL)) {ret=-EINVAL;break;}
   have_data_addr = true;
  } else if (!strcmp(part, "data_port")) {
   have_data_port = true;
   ret = kstrtouint(value, 10, &data_port);
  } else if (!strcmp(part, "token_fd")) {
   if (have_token) {ret=-EINVAL;break;}
   have_token = true;
   ret = kstrtoint(value, 10, &token_fd);
  } else if (!strcmp(part, "cache_bytes") || !strcmp(part, "mem_budget")) {
   /* One cap for ALL client memory: page cache (dirty + read pages),
    * transport buffers and the dedup cache together never exceed it.
    * Absolute bytes or "N%" of total RAM; absent means 10% of RAM. */
   if (have_cap) { ret = -EINVAL; break; }
   ret = dtfs_parse_mem_size(value, &cap);
   have_cap = true;
  } else if (!strcmp(part, "dedup_bytes")) {
   ret = kstrtou64(value, 10, &dedup);
   have_dedup = true;
  } else if (!strcmp(part, "rcache_bytes")) {
   ret = kstrtou64(value, 10, &rcache);
  } else if (!strcmp(part, "fsync")) {
   /* fsync=memory: the server acknowledges writes into its memory and the
    * client skips the durable FSYNC barrier; fsync=durable (default) keeps
    * the checkpoint barrier contract.  Must match the server's policy. */
   if (!strcmp(value, "memory"))
    fsync_memory = true;
   else if (!strcmp(value, "durable")) {
    fsync_memory = false;
    /* A01-C3: an explicit durability request must never be accepted
     * silently -- an application cannot otherwise tell which barrier it
     * actually gets.  The effective durability is the server's policy: the
     * kernel DTF1 server answers DTFS_FSYNC as a memory-visible no-op
     * (durable collection is the control plane checkpoint job), while the
     * Rust server performs the checkpoint barrier.  The default (option
     * absent) stays silent on purpose. */
    pr_info("dtfs: mount option fsync=durable given explicitly: the client will send the FSYNC barrier to the server; effective durability follows the server's fsync policy (kernel DTF1 server: memory-visible barrier only, durable collection is the control plane checkpoint job; Rust server: checkpoint barrier)\n");
   } else
    ret = -EINVAL;
  } else if (!strcmp(part, "meta_batch")) {
   /* meta_batch=off downgrades CLOSE delivery to one op per round trip even
    * when the server grants DTFS_CAP_META_BATCH (regression switch for the
    * op35 close/writeback race; default on). */
   if (!strcmp(value, "off"))
    meta_batch_off = true;
   else if (!strcmp(value, "on"))
    meta_batch_off = false;
   else
    ret = -EINVAL;
  } else if (!strcmp(part, "umount_drain_ms")) {
   /* D4: bounded umount/shutdown drain (see the module param comment). */
   ret = kstrtouint(value, 10, &umount_drain);
  } else if (!strcmp(part, "rpc_slots")) {
   ret = kstrtouint(value, 10, &slots);
  } else if (!strcmp(part, "min_slots")) {
   ret = kstrtouint(value, 10, &min_slots);
  } else if (!strcmp(part, "read_bps")) {
   ret=kstrtou64(value,10,&read_bps);
  } else if (!strcmp(part, "write_bps")) {
   ret=kstrtou64(value,10,&write_bps);
  } else if (!strcmp(part, "exclusive")) {
   ret = kstrtouint(value, 10, &exclusive);
  } else if (!strcmp(part, "local_meta")) {
   /* G11 W1: enable the local metadata journal on a shared (non-exclusive)
    * mount.  The mount still uses its shared claim as the epoch source and
    * stays on one synchronous RPC per metadata op unless the server grants
    * LOCAL_META + JOURNAL_V2 (see dtfs_journal_ok).  Default off; an
    * exclusive mount keeps today's default-on behavior. */
   if (!strcmp(value, "on"))
    local_meta = 1;
   else if (!strcmp(value, "off"))
    local_meta = 0;
   else
    ret = kstrtouint(value, 10, &local_meta);
  } else if (!strcmp(part, "writeback_frame_bytes")) {
   /* W2 write-frame geometry: the mount's writeback frame ceiling.  Only a
    * server that grants DTFS_CAP_WRITE_FRAME_4M receives frames above the
    * legacy DTFS_MAX_PAYLOAD, so on a legacy server this only changes the
    * slot buffer/aggregation ceiling and the wire stays at 1 MiB. */
   ret = kstrtouint(value, 10, &wb_frame);
   wb_frame_given = true;
  } else if (!strcmp(part, "sock_buf_bytes")) {
   ret = kstrtou64(value, 10, &sock);
  } else if (!strcmp(part, "dirty_age_ms")) {
   ret = kstrtouint(value, 10, &dirty_age);
  } else if (!strcmp(part, "root_ino")) {
   ret = kstrtou64(value, 10, &root);
  } else if (!strcmp(part, "report_fstype")) {
   if (!strcmp(value, "none")) report_fstype = 0;
   else if (!strcmp(value, "ext4")) report_fstype = 0xEF53;
   else if (!strcmp(value, "xfs")) report_fstype = 0x58465342;
   else if (!strcmp(value, "btrfs")) report_fstype = 0x9123683E;
   else ret = -EINVAL;
  } else if (!strcmp(part, "cache_disk_path")) {
   /* Per-mount override of the node-level cache root.  The path is
    * validated below; commas can never appear here because mount data is
    * comma-separated. */
   kfree(sbi->cache_disk_path);
   sbi->cache_disk_path = kstrdup(value, GFP_KERNEL);
   if (!sbi->cache_disk_path) { ret = -ENOMEM; break; }
   cdisk_path_given = true;
  } else if (!strcmp(part, "cache_disk_bytes")) {
   ret = dtfs_cdisk_parse_u64(value, &cdisk_bytes);
   cdisk_bytes_given = true;
  } else if (!strcmp(part, "cache_disk_percent")) {
   ret = dtfs_cdisk_parse_percent(value, &cdisk_percent);
   cdisk_percent_given = true;
  } else if (!strcmp(part, "cache_disk_verify")) {
   ret = dtfs_cdisk_parse_bool(value, &cdisk_verify);
   cdisk_verify_given = true;
  } else if (!strcmp(part, "cache_disk_dirty")) {
   /* G11 W2: on = staging with the automatic capacity; off disables. */
   bool on;

   ret = dtfs_cdisk_parse_bool(value, &on);
   cdisk_dirty_given = true;
   if (!ret)
    cdisk_dirty_bytes = on ? U64_MAX : 0;
  } else if (!strcmp(part, "cache_disk_dirty_bytes")) {
   ret = dtfs_cdisk_parse_u64(value, &cdisk_dirty_bytes);
   cdisk_dirty_bytes_given = true;
  } else if (!strcmp(part, "prefetch")) {
   /* Mount prefetch kill switch (default on; prd/mount-prefetch.md):
    * prefetch=0 skips the op-44 walk entirely. */
   ret = kstrtouint(value, 10, &pf_enabled);
  } else if (!strcmp(part, "prefetch_wait_ms")) {
   ret = kstrtouint(value, 10, &pf_wait_ms);
  } else if (!strcmp(part, "prefetch_max_blob_bytes")) {
   ret = dtfs_cdisk_parse_u64(value, &pf_blob);
  } else if (!strcmp(part, "statfs_usage")) {
   /* statfs_usage=mount_root|path (prd/csi-per-pv-df.md): the USAGE(43)
    * subtree that fills statfs "used".  mount_root keeps the historical
    * K-14 behaviour; path gives every directory (a csidata PV bind root)
    * its own df answer.  Default mount_root = zero behavior change. */
   if (!strcmp(value, "mount_root"))
    statfs_usage = DTFS_STATFS_USAGE_MOUNT_ROOT;
   else if (!strcmp(value, "path"))
    statfs_usage = DTFS_STATFS_USAGE_PATH;
   else
    ret = -EINVAL;
  } else if (!strcmp(part, "transport")) {
   if (!strcmp(value, "tcp"))
    transport_local = false;
   else if (!strcmp(value, "local"))
    transport_local = true;
   else
    ret = -EINVAL;
  } else if (!strcmp(part, "max_dirty_bytes")) {
   ret = dtfs_parse_mem_size(value, &max_dirty_bytes);
  } else if (!strcmp(part, "dirty_admit_ms")) {
   ret = kstrtou32(value, 10, &dirty_admit_ms);
  } else if (!strcmp(part, "max_inflight_rpcs")) {
   ret = kstrtou32(value, 10, &max_inflight_rpcs);
  } else if (!strcmp(part, "max_inflight_bytes")) {
   ret = dtfs_parse_mem_size(value, &max_inflight_bytes);
  } else if (!strcmp(part, "max_cached_inodes")) {
   ret = kstrtou64(value, 10, &max_cached_inodes);
  } else if (!strcmp(part, "max_cached_dentries")) {
   ret = kstrtou64(value, 10, &max_cached_dentries);
  } else if (!strcmp(part, "max_open_files")) {
   ret = kstrtou32(value, 10, &max_open_files);
  } else if (!strcmp(part, "read_iops")) {
   ret = kstrtou64(value, 10, &read_iops);
  } else if (!strcmp(part, "write_iops")) {
   ret = kstrtou64(value, 10, &write_iops);
  } else if (!strcmp(part, "meta_iops")) {
   ret = kstrtou64(value, 10, &meta_iops);
  } else if (!strcmp(part, "read_bytes_per_sec")) {
   ret = dtfs_parse_mem_size(value, &read_bytes_per_sec);
  } else if (!strcmp(part, "write_bytes_per_sec")) {
   ret = dtfs_parse_mem_size(value, &write_bytes_per_sec);
  } else if (!strcmp(part, "quota_bytes")) {
   ret = dtfs_parse_mem_size(value, &quota_bytes);
  } else if (!strcmp(part, "quota_inodes")) {
   ret = kstrtou64(value, 10, &quota_inodes);
  } else if (!strcmp(part, "acl_mode")) {
   if (!strcmp(value, "off"))
    acl_mode = DTFS_ACL_MODE_OFF;
   else if (!strcmp(value, "enforce"))
    acl_mode = DTFS_ACL_MODE_ENFORCE;
   else if (!strcmp(value, "audit"))
    acl_mode = DTFS_ACL_MODE_AUDIT;
   else
    ret = -EINVAL;
  } else if (!strcmp(part, "acl_default")) {
   if (!strcmp(value, "allow"))
    acl_default = DTFS_ACL_EFFECT_ALLOW;
   else if (!strcmp(value, "deny"))
    acl_default = DTFS_ACL_EFFECT_DENY;
   else
    ret = -EINVAL;
  } else if (!strcmp(part, "sha256_fmt")) {
   if (!strcmp(value, "hex"))
    sha256_raw = false;
   else if (!strcmp(value, "raw"))
    sha256_raw = true;
   else
    ret = -EINVAL;
  } else { ret = -EINVAL; }
  if (ret)
   break;
 }
 kfree(options);
 if (ret)
  return ret;
 /* Phase 4 local-disk cache: cache_disk_enable is the total switch.  A mount
  * that passes cache_disk_* while the switch is off is refused outright
  * (never silently ignored); when the switch is on, module parameters are
  * the node-level defaults and the mount overrides path/capacity/verify. */
 if (cdisk_path_given || cdisk_bytes_given || cdisk_percent_given ||
     cdisk_verify_given || cdisk_dirty_given || cdisk_dirty_bytes_given) {
  if (!dtfs_cache_disk_enable) {
   pr_err("dtfs: cache_disk_* mount options require the cache_disk_enable module parameter\n");
   return -EINVAL;
  }
 }
 if (cdisk_dirty_given && cdisk_dirty_bytes_given) {
  pr_err("dtfs: cache_disk_dirty and cache_disk_dirty_bytes are mutually exclusive\n");
  return -EINVAL;
 }
 if (cdisk_dirty_bytes_given) {
  if (cdisk_dirty_bytes && (cdisk_dirty_bytes < PAGE_SIZE ||
                            cdisk_dirty_bytes > (1ULL << 40))) {
   pr_err("dtfs: cache_disk_dirty_bytes=%llu out of range (0 or 4 KiB..1 TiB)\n",
          cdisk_dirty_bytes);
   return -EINVAL;
  }
  sbi->cache_disk_dirty_bytes = cdisk_dirty_bytes;
 } else if (cdisk_dirty_given) {
  sbi->cache_disk_dirty_bytes = cdisk_dirty_bytes;
 } else if (dtfs_cache_disk_enable) {
  if (!READ_ONCE(dtfs_cache_disk_dirty_enable))
   sbi->cache_disk_dirty_bytes = 0;
  else
   sbi->cache_disk_dirty_bytes = READ_ONCE(dtfs_cache_disk_dirty_bytes) ?
                                  READ_ONCE(dtfs_cache_disk_dirty_bytes) :
                                  U64_MAX;
 }
 if (dtfs_cache_disk_enable) {
  struct dtfs_cdisk_config cdisk = {
   .enabled = true,
   .verify = cdisk_verify,
   .percent = cdisk_percent,
   .bytes = cdisk_bytes,
   .min_free_bytes = dtfs_cache_disk_min_free,
   .block_bytes = dtfs_cache_disk_block,
   .path = sbi->cache_disk_path ? sbi->cache_disk_path :
                                  dtfs_cache_disk_path,
  };

  if (dtfs_cdisk_validate(&cdisk)) {
   pr_err("dtfs: cache_disk configuration rejected: path=%s percent=%u bytes=%llu min_free=%llu block=%llu\n",
          cdisk.path ? cdisk.path : "(none)", cdisk.percent,
          cdisk.bytes, cdisk.min_free_bytes, cdisk.block_bytes);
   return -EINVAL;
  }
  sbi->cache_disk = cdisk;
 }
 if ((!transport_local && (!have_addr || !have_token || token_fd < 0 || !port || port > 65535)) ||
     data_port > 65535 || ((data_addr != 0) != (data_port != 0)) ||
     !slots || slots > DTFS_MAX_SLOTS || !min_slots || min_slots > DTFS_MAX_SLOTS || !root ||
     exclusive > 1 || local_meta > 1 ||
     sock < DTFS_SOCK_BUF_MIN || sock > DTFS_SOCK_BUF_MAX ||
     dirty_age < DTFS_DIRTY_AGE_MS_MIN || dirty_age > DTFS_DIRTY_AGE_MS_MAX ||
     pf_enabled > 1 || pf_wait_ms > DTFS_PREFETCH_WAIT_MS_MAX ||
     pf_blob > DTFS_PREFETCH_BLOB_HARD_CAP)
  return -EINVAL;
 if (!transport_local && !have_data_addr && !have_data_port &&
     !ipv4_is_loopback(sbi->address.sin_addr.s_addr)) {
  unsigned int def_port = READ_ONCE(dtfs_default_remote_data_port);
  if (def_port > 0 && def_port <= 65535) {
   data_addr = htonl(INADDR_LOOPBACK);
   data_port = def_port;
   have_data_addr = true;
   have_data_port = true;
  }
 }
 has_data = (have_data_addr && have_data_port && data_addr != 0 && data_port != 0);
 /* W2 / v0.2: an explicit mount option out of range is an error; the module
  * default was already clamped above.  When the split data channel is active
  * and no explicit writeback_frame_bytes was supplied, default to 4 MiB so
  * DTFS_CAP_WRITE_FRAME_4M is utilized immediately over loopback. */
 if (wb_frame_given &&
     (wb_frame < DTFS_MAX_PAYLOAD || wb_frame > DTFS_WRITE_FRAME_MAX))
  return -EINVAL;
 if (has_data && !wb_frame_given)
  wb_frame = DTFS_WRITE_FRAME_MAX;
 wb_frame = round_up(wb_frame, PAGE_SIZE);
 sbi->prefetch_enabled = pf_enabled ? true : false;
 sbi->prefetch_wait_ms = pf_wait_ms;
 sbi->prefetch_max_blob_bytes = pf_blob;
 sbi->prefetch_max_dirs = DTFS_PREFETCH_MAX_DIRS;
 sbi->prefetch_max_entries = DTFS_PREFETCH_MAX_ENTRIES;
 sbi->prefetch_max_meta_bytes = DTFS_PREFETCH_MAX_META_BYTES;
 sbi->prefetch_max_files = DTFS_PREFETCH_MAX_FILES;
 sbi->prefetch_max_file_bytes = DTFS_PREFETCH_MAX_FILE_BYTES;
 sbi->prefetch_frame_bytes = DTFS_PREFETCH_FRAME_BYTES;
 sbi->prefetch_min_recent_reads = DTFS_PREFETCH_MIN_RECENT;
 /* One memory cap: cache_bytes/mem_budget (absolute or "N%") bounds page
  * cache + transport + dedup cache together; absent means 10% of total RAM.
  * The dedup cache defaults to an eighth of the cap (max 64 MiB) and is
  * RESERVED, so the sum of all client buffers provably never exceeds the
  * cap.  When the requested transport parameters do not fit under the cap
  * they are shrunk (dedup first, then socket buffers, then slots) instead of
  * failing the mount; the resolved values are logged and shown in options. */
 if (!have_cap)
  cap = (u64)totalram_pages() * PAGE_SIZE / 10;
 if (!cap || cap > (1ULL << 40))
  return -EINVAL;
 /* D3 mount guard: a cache_bytes larger than the node pool cap can never be
  * honoured -- the pool refuses every charge past its own cap, so the mount
  * would otherwise advertise a local budget the node will never admit
  * (2026-11-12 build campaign: 8 GiB mounts on a 10%-of-RAM pool).  Clamp
  * explicitly and say so; the transport shrink loop below then re-validates
  * the fixed costs against the clamped cap. */
 if (READ_ONCE(dtfs_pool.cap) && cap > READ_ONCE(dtfs_pool.cap)) {
  pr_warn("dtfs: cache_bytes=%llu exceeds node pool cap=%llu; clamped to the pool cap (raise pool_bytes for full-size caches)\n",
          cap, READ_ONCE(dtfs_pool.cap));
  cap = READ_ONCE(dtfs_pool.cap);
 }
 if (!have_dedup)
  dedup = min_t(u64, cap / 8, 64ULL << 20);
 dedup = round_up(dedup, PAGE_SIZE);
 if (dedup > cap)
  dedup = cap;
 if (rcache == U64_MAX)
  rcache = min_t(u64, cap / 16, 8ULL << 20);
 rcache = round_up(rcache, PAGE_SIZE);
 /* Admission: the mount must fit its own cap AND the node pool, and the
  * page cache keeps the floor share (G11 W6).  UC-036 reserves min_slots
  * (default 1) base connection(s) up front plus the small slot-descriptor
  * array; surplus connections charge dynamically only when benefit-gated
  * scale-up opens them.  Pre-size sock against min(slots, 4) on small
  * mounts so adaptive scale-up does not burn 8 MiB/socket on a 24-64 MiB
  * budget, while keeping full 4 MiB socket buffers on large mounts. */
 if (min_slots > slots)
  min_slots = slots;
 {
  u64 pct = clamp_t(uint, READ_ONCE(dtfs_page_budget_floor_pct), 5U, 90U);
  u64 floor = cap / 100 * pct;
  unsigned int sizing_slots = max_t(unsigned int, min_slots,
                                    min_t(unsigned int, slots, 4U));

  page_floor = max_t(u64, DTFS_MIN_PAGE_BUDGET, floor);
  while (sock > DTFS_SOCK_BUF_PREF &&
         dtfs_mount_fixed_cost(sizing_slots, sizing_slots, sock, wb_frame, has_data) +
         page_floor + dedup + rcache > cap)
   sock = max_t(u64, sock / 2, (u64)DTFS_SOCK_BUF_PREF);
 }
 fixed = dtfs_mount_fixed_cost(slots, min_slots, sock, wb_frame, has_data);
 while (fixed + page_floor + dedup + rcache > cap ||
        fixed + page_floor + dedup + rcache > dtfs_pool_available()) {
  if (sock > DTFS_SOCK_BUF_PREF) {
   sock = max_t(u64, sock / 2, (u64)DTFS_SOCK_BUF_PREF);
   fixed = dtfs_mount_fixed_cost(slots, min_slots, sock, wb_frame, has_data);
   continue;
  }
  if (has_data && !wb_frame_given && wb_frame > DTFS_MAX_PAYLOAD) {
   wb_frame = max_t(unsigned int, wb_frame / 2, DTFS_MAX_PAYLOAD);
   fixed = dtfs_mount_fixed_cost(slots, min_slots, sock, wb_frame, has_data);
   continue;
  }
  if (dedup > (8ULL << 20)) {
   dedup /= 2;
   if (dedup < PAGE_SIZE)
    dedup = 0;
   continue;
  }
  if (rcache > (2ULL << 20) && dedup) {
   rcache /= 2;
   if (rcache < PAGE_SIZE)
    rcache = 0;
   continue;
  }
  if (sock > DTFS_SOCK_BUF_MIN) {
   sock = max_t(u64, sock / 2, (u64)DTFS_SOCK_BUF_MIN);
   fixed = dtfs_mount_fixed_cost(slots, min_slots, sock, wb_frame, has_data);
   continue;
  }
  if (min_slots > 1U) {
   min_slots /= 2;
   if (!min_slots)
    min_slots = 1U;
   if (slots < min_slots)
    slots = min_slots;
   fixed = dtfs_mount_fixed_cost(slots, min_slots, sock, wb_frame, has_data);
   continue;
  }
  if (dedup) {
   dedup /= 2;
   if (dedup < PAGE_SIZE)
    dedup = 0;
   continue;
  }
  if (rcache) {
   rcache /= 2;
   if (rcache < PAGE_SIZE)
    rcache = 0;
   continue;
  }
  pr_err("dtfs: memory cap %llu cannot hold transport %llu + page floor %llu\n",
         cap, fixed, page_floor);
  return -EINVAL;
 }
 if (sock != sock_given || slots != slots_given)
  pr_info("dtfs: memory cap %llu fits with slots %u->%u sock_buf %llu->%llu (transport %llu)\n",
          cap, slots_given, slots, sock_given, sock, fixed);
 sbi->address.sin_family = AF_INET;
 sbi->address.sin_port = htons(port);
 if (has_data) {
  sbi->data_address.sin_family = AF_INET;
  sbi->data_address.sin_addr.s_addr = data_addr;
  sbi->data_address.sin_port = htons(data_port);
  sbi->has_data_channel = true;
 }
 sbi->slots_count = slots;
 sbi->min_slots = min_slots;
 sbi->cache_bytes = cap;
 /* cap <= dtfs_pool.cap by construction: the request was clamped above. */
 sbi->page_cache_bytes = cap - fixed - dedup - rcache;
 sbi->dedup_budget = dedup;
 sbi->rcache_budget = rcache;
 sbi->pool = &dtfs_pool;
 sbi->pool_reserve_total = fixed + dedup + rcache;
 sbi->root_ino = root;
 sbi->report_fstype = (u32)report_fstype;
 sbi->report_fsid = report_fstype ? dtfs_report_fsid(sbi, root) : 0;
 sbi->statfs_usage = statfs_usage ? DTFS_STATFS_USAGE_PATH :
                                   DTFS_STATFS_USAGE_MOUNT_ROOT;
 sbi->wb_frame_bytes = wb_frame;
 sbi->sock_buf_bytes = sock;
 sbi->dirty_age_ms = dirty_age;
 sbi->dirty_age = msecs_to_jiffies(dirty_age);
 sbi->umount_drain_ms = clamp_t(unsigned int,
                                umount_drain ? umount_drain
                                             : READ_ONCE(dtfs_umount_drain_ms),
                                1000U, 600000U);
 sbi->dirty_hard_line = msecs_to_jiffies(DTFS_DIRTY_HARD_LINE_MS);
 sbi->claim_exclusive = exclusive != 0;
 sbi->local_meta_opt = local_meta != 0;
 sbi->fsync_memory = fsync_memory;
 sbi->meta_batch_off = meta_batch_off;
 ret=dtfs_reserve(sbi,fixed + dedup + rcache);
 if (ret)
  return ret;
 mutex_lock(&dtfs_pool.dedup_lock);
 dtfs_pool.dedup_cap += dedup;
 mutex_unlock(&dtfs_pool.dedup_lock);
 mutex_lock(&dtfs_pool.rcache_lock);
 dtfs_pool.rcache_cap += rcache;
 mutex_unlock(&dtfs_pool.rcache_lock);
 sbi->pool_joined = true;
 sbi->read_bps=read_bps; sbi->write_bps=write_bps;
 sbi->transport_local = transport_local;
 sbi->sha256_raw = sha256_raw;
 sbi->max_dirty_bytes = max_dirty_bytes;
 sbi->dirty_admit_ms = clamp_t(u32, dirty_admit_ms, 50U, 300000U);
 sbi->max_inflight_rpcs = max_inflight_rpcs;
 sbi->max_inflight_bytes = max_inflight_bytes;
 sbi->max_cached_inodes = max_cached_inodes;
 sbi->max_cached_dentries = max_cached_dentries;
 sbi->max_open_files = max_open_files;
 sbi->read_iops = read_iops;
 sbi->write_iops = write_iops;
 sbi->meta_iops = meta_iops;
 sbi->read_bytes_per_sec = read_bytes_per_sec;
 sbi->write_bytes_per_sec = write_bytes_per_sec;
 sbi->quota_bytes = quota_bytes;
 sbi->quota_inodes = quota_inodes;
 sbi->acl_mode = acl_mode;
 sbi->acl_default = acl_default;
 dtfs_gcra_reinit(sbi);
 mutex_init(&sbi->read_rate_lock); mutex_init(&sbi->write_rate_lock); mutex_init(&sbi->reclaim_lock);
 if (transport_local)
  return 0;
 return dtfs_load_token(sbi, token_fd);
}
static int dtfs_slot_pool_init(struct dtfs_slot_pool *pool,
                               const struct sockaddr_in *addr, bool is_data,
                               unsigned int slots_count, unsigned int min_slots,
                               u32 buf_bytes)
{
 unsigned int i;

 pool->address = *addr;
 pool->is_data = is_data;
 pool->slots_count = slots_count;
 pool->min_slots = min_slots;
 pool->active_slots = max_t(unsigned int, min_slots, 1U);
 pool->buf_bytes = buf_bytes;
 spin_lock_init(&pool->queue_lock);
 for (i = 0; i < DTFS_PRIO_COUNT; i++)
  INIT_LIST_HEAD(&pool->waiters[i]);
 atomic_set(&pool->cursor, 0);
 pool->slots = kcalloc(slots_count, sizeof(*pool->slots), GFP_KERNEL);
 if (!pool->slots)
  return -ENOMEM;
 for (i = 0; i < slots_count; i++) {
  pool->slots[i].pool = pool;
  mutex_init(&pool->slots[i].lock);
 }
 /* UC-036: allocate only base slot buffer(s) [0..min_slots) at mount
  * (default 1 = slot[0]); surplus slots allocate and connect lazily when
  * benefit-gated scale-up opens them. */
 for (i = 0; i < pool->active_slots; i++) {
  pool->slots[i].buffer = kvzalloc(buf_bytes, GFP_KERNEL | __GFP_NORETRY);
  if (!pool->slots[i].buffer)
   return -ENOMEM;
 }
 return 0;
}
static int dtfs_fill_super(struct super_block *sb, void *data, int silent)
{
 struct dtfs_sb *sbi;
 struct dtfs_stat stat;
 struct inode *inode;
 unsigned int i;
 size_t len;
 int ret;
 dtf1_proto_build_asserts();
 dtfs_local_transport_build_asserts();
 BUILD_BUG_ON(sizeof(struct dtfs_disk_hdr) != 32);
 sbi = kzalloc(sizeof(*sbi), GFP_KERNEL);
 if (!sbi)
  return -ENOMEM;
 sb->s_fs_info = sbi;
 sb->s_op = &dtfs_super_ops;
 sb->s_export_op = &dtfs_export_ops;
 INIT_LIST_HEAD(&sbi->mount_node);
 xa_init(&sbi->live_inodes);
 spin_lock_init(&sbi->clean_lru_lock);
 INIT_LIST_HEAD(&sbi->clean_lru);
 atomic64_set(&sbi->cached_dentries, 0);
 INIT_DELAYED_WORK(&sbi->meta_trim_work, dtfs_meta_trim_work_fn);
 sbi->meta_trim_initialized = true;
 init_waitqueue_head(&sbi->inflight_wait);
 spin_lock_init(&sbi->gcra_lock);
 mutex_init(&sbi->acl_lock);
 RCU_INIT_POINTER(sbi->acl_table, NULL);
 spin_lock_init(&sbi->local_coh_lock);
 INIT_WORK(&sbi->local_coh_work, dtfs_local_coh_work_fn);
 sbi->local_coh_initialized = true;
 sbi->budget=kzalloc(sizeof(*sbi->budget),GFP_KERNEL);
 if(!sbi->budget){kfree(sbi);sb->s_fs_info=NULL;return -ENOMEM;}
 /* Per-CPU hot-path counters.  The two allocation failures here are the only
  * early returns of fill_super; every later setup failure goes through
  * dtfs_put_super(), which frees this, so it cannot leak. */
 sbi->hot=alloc_percpu(struct dtfs_hotstats);
 if(!sbi->hot){kfree(sbi->budget);kfree(sbi);sb->s_fs_info=NULL;return -ENOMEM;}
 atomic64_set(&sbi->budget->used,0);refcount_set(&sbi->budget->refs,1);
 INIT_LIST_HEAD(&sbi->pool_node);
 atomic64_set(&sbi->dedup_epoch, 1);
 sbi->sb=sb;do{sbi->mount_id=get_random_u64();}while(!sbi->mount_id);
 /* D9/L3: the mount owner identity is the mount(2) caller's, captured here
  * once while that task is still current.  Every later AUTH (including
  * reconnects driven by kworkers) replays this pair, so the server-side
  * owner record can never be overwritten by a kernel-context reconnect. */
 {
  struct pid_namespace *pns = task_active_pid_ns(current);

  sbi->owner_pidns = pns ? (u64)pns->ns.inum : 0;
  sbi->owner_pid = (u32)task_tgid_nr(current);
  /* QA-001 B13-C3: the mounting uid rides the AUTH header's size slot (0 =
   * root, which is also what every older client sends).  Captured once here
   * for the same reason as the owner pid: reconnects from kworker contexts
   * must replay the mount(2) caller's identity, not current's. */
  sbi->owner_uid = from_kuid(&init_user_ns, current_fsuid());
 }
 INIT_DELAYED_WORK(&sbi->lease_work,dtfs_lease_work);sbi->lease_work_initialized=true;
 INIT_DELAYED_WORK(&sbi->pool_watch_work, dtfs_pool_watch_work);
 sbi->pool_watch_initialized = true;
 {
  int w;
  for (w = 0; w < DTFS_DIRTY_WORKERS; w++) {
   sbi->dirty_workers[w].sbi = sbi;
   INIT_DELAYED_WORK(&sbi->dirty_workers[w].work, dtfs_dirty_work);
  }
  sbi->dirty_workers_initialized = true;
  sbi->dirty_dispatch_stop = false;
  atomic_set(&sbi->dirty_cursor, 0);
 }
 /* dtfs_put_super() may run for failures before option parsing completes. */
 spin_lock_init(&sbi->dirty_lock);
 INIT_LIST_HEAD(&sbi->dirty_inodes);
 spin_lock_init(&sbi->close_lock);
 spin_lock_init(&sbi->fh_track_lock);
 {
  unsigned int fbt;

  for (fbt = 0; fbt < DTFS_FH_TRACK_BUCKETS; fbt++)
   INIT_HLIST_HEAD(&sbi->fh_tracks[fbt]);
 }
 INIT_DELAYED_WORK(&sbi->close_timeout_work, dtfs_close_timeout_work);
 mutex_init(&sbi->epoch_lock);
 INIT_DELAYED_WORK(&sbi->epoch_sweep_work, dtfs_epoch_sweep_work_fn);
 mutex_init(&sbi->coherence_lock);
 INIT_WORK(&sbi->coherence_inval_work, dtfs_coherence_inval_work_fn);
 sbi->coherence_inval_initialized = true;
 atomic64_set(&sbi->coherence_inval_seq, 0);
 INIT_LIST_HEAD(&sbi->close_queue);
 atomic_set(&sbi->close_queued, 0);
 INIT_WORK(&sbi->close_work, dtfs_close_work);
 sbi->close_work_initialized = true;
 spin_lock_init(&sbi->discard_lock);
 INIT_LIST_HEAD(&sbi->discard_queue);
 atomic_set(&sbi->discard_queued, 0);
 INIT_WORK(&sbi->discard_work, dtfs_discard_work);
 sbi->discard_work_initialized = true;
 spin_lock_init(&sbi->attr_sync_lock);
 INIT_LIST_HEAD(&sbi->attr_sync_queue);
 INIT_DELAYED_WORK(&sbi->attr_sync_work, dtfs_attr_sync_work);
 mutex_init(&sbi->attr_sync_send_lock);
 atomic_set(&sbi->attr_sync_queued, 0);
 sbi->attr_sync_initialized = true;
 spin_lock_init(&sbi->rdp_lock);
 INIT_LIST_HEAD(&sbi->rdp_queue);
 INIT_WORK(&sbi->rdp_work, dtfs_rdp_work);
 sbi->rdp_initialized = true;
 spin_lock_init(&sbi->read_lock);
 INIT_LIST_HEAD(&sbi->read_queue);
 {
  int r;
  for (r = 0; r < DTFS_READ_WORKERS_MAX; r++) {
   sbi->read_workers[r].sbi = sbi;
   INIT_WORK(&sbi->read_workers[r].work, dtfs_read_work);
  }
  sbi->read_workers_initialized = true;
  atomic_set(&sbi->read_cursor, 0);
 }
 spin_lock_init(&sbi->lookup_lock);
 INIT_LIST_HEAD(&sbi->lookup_queue);
 atomic_set(&sbi->lookup_inflight, 0);
 atomic_set(&sbi->read_inflight, 0);
 atomic_set(&sbi->drain_state, DTFS_DRAIN_HEALTHY);
 atomic64_set(&sbi->drain_last_progress, (s64)jiffies);
 init_waitqueue_head(&sbi->read_progress);
 /* B10 w16: the read plane starts "alive as of mount"; the dead-plane
  * latch arms only after a READ has burned a full transport budget with no
  * successful reply in that window. */
 sbi->read_ok_at = jiffies;
 init_waitqueue_head(&sbi->prefetch_wait);
 sbi->lookup_worker.sbi = sbi;
 INIT_WORK(&sbi->lookup_worker.work, dtfs_lookup_work);
 sbi->lookup_initialized = true;
 spin_lock_init(&sbi->journal_lock);
 INIT_LIST_HEAD(&sbi->journal_queue);
 sbi->journal_queued = 0;
 INIT_DELAYED_WORK(&sbi->journal_work, dtfs_journal_work);
 init_waitqueue_head(&sbi->journal_progress);
 init_waitqueue_head(&sbi->journal_space);
 mutex_init(&sbi->ino_lease_lock);
 atomic64_set(&sbi->ino_next, 0);
 atomic64_set(&sbi->ino_end, 0);
 atomic64_set(&sbi->ino_high_water, 0);
 sbi->ino_lease_epoch = 0;
 sbi->claim_epoch_jiffies = jiffies;
 atomic64_set(&sbi->journal_enq, 0);
 atomic64_set(&sbi->journal_applied, 0);
 atomic64_set(&sbi->journal_bytes, 0);
 atomic64_set(&sbi->journal_urgent_seq, 0);
 atomic64_set(&sbi->dir_cookie, 0);
 /* K-P1-1: dedicated unbound+mem-reclaim workqueue for journal_work so
  * metadata journal flushes never contend with bound system_wq or stall
  * under memory reclaim. */
 sbi->journal_wq = alloc_workqueue("dtfs_journal",
                                   WQ_UNBOUND | WQ_MEM_RECLAIM, 1);
 if (!sbi->journal_wq) {
  ret = -ENOMEM;
  goto failed;
 }
 sbi->journal_initialized = true;
 atomic_set(&sbi->wb_queued, 0);
 atomic_set(&sbi->reclaim_window, 0);
 ret = dtfs_parse_options(sbi, data);
 if (ret)
  goto failed;
 /* Phase 4: bind the node-level disk store before any read can be served.
  * A configuration error fails the mount explicitly; runtime failures inside
  * the store only bypass (never a data error). */
 ret = dtfs_disk_store_start(sbi);
 if (ret)
  goto failed;
 /* G11 W2: bind this mount's dirty-staging namespace (no-op unless the
  * cache disk and a staging capacity are configured). */
 ret = dtfs_stage_start(sbi);
 if (ret)
  goto failed;
 sbi->meta_ttl = sbi->claim_exclusive ? DTFS_CLAIM_META_TTL : DTFS_COMPAT_META_TTL;
 /* Best effort: frames in flight across inodes; NULL falls back inline. */
 sbi->wb_wq = alloc_workqueue("dtfs_wb", WQ_UNBOUND | WQ_MEM_RECLAIM,
                              DTFS_WB_MAX_ACTIVE);
 atomic64_set(&sbi->request_id, 0);
 ret = dtfs_slot_pool_init(&sbi->ctrl_pool, &sbi->address, false,
                           sbi->slots_count, sbi->min_slots,
                           sbi->has_data_channel ? DTFS_MAX_PAYLOAD
                                                 : sbi->wb_frame_bytes);
 if (ret)
  goto failed;
 if (sbi->has_data_channel) {
  sbi->data_slots = kzalloc(sizeof(*sbi->data_slots), GFP_KERNEL);
  if (!sbi->data_slots) {
   ret = -ENOMEM;
   goto failed;
  }
  ret = dtfs_slot_pool_init(sbi->data_slots, &sbi->data_address, true,
                            sbi->slots_count, sbi->min_slots,
                            sbi->wb_frame_bytes);
  if (ret)
   goto failed;
 }
 ret=super_setup_bdi(sb);
 if(ret)goto failed;
 sb->s_bdi->ra_pages=DTFS_MAX_PAYLOAD/PAGE_SIZE;
 sb->s_d_op=&dtfs_dentry_ops;
 sb->s_magic = DTFS_MAGIC;
 sb->s_blocksize = PAGE_SIZE;
 sb->s_blocksize_bits = PAGE_SHIFT;
 sb->s_maxbytes = MAX_LFS_FILESIZE;
 sb->s_time_gran = 1;
 sb->s_flags |= SB_POSIXACL;
 sb->s_xattr = dtfs_xattr_handlers;
 if (sbi->transport_local) {
  ret = dtfs_local_connect_init(sbi);
  if (ret)
   goto failed;
 }
 ret = dtfs_rpc(sb, DTFS_GETATTR, sbi->root_ino, 0, 0, 0, 0,
                NULL, 0, &stat, sizeof(stat), &len);
 if (ret)
  goto failed;
 if (!sbi->transport_local) {
  for (i = 1; i < min_t(unsigned int, sbi->ctrl_pool.active_slots, 4U); i++) {
   struct dtfs_slot *slot = &sbi->ctrl_pool.slots[i];

   mutex_lock(&slot->lock);
   slot->deadline = jiffies + msecs_to_jiffies(1500);
   (void)dtfs_connect(sbi, slot);
   mutex_unlock(&slot->lock);
  }
 }
 if (sbi->has_data_channel) {
  struct dtfs_slot *dslot = &sbi->data_slots->slots[0];

  mutex_lock(&dslot->lock);
  dslot->deadline = jiffies + DTFS_TIMEOUT;
  ret = dtfs_connect(sbi, dslot);
  mutex_unlock(&dslot->lock);
  if (ret) {
   pr_err("dtfs: data channel %pI4:%u connect failed (%d)\n",
          &sbi->data_address.sin_addr.s_addr,
          ntohs(sbi->data_address.sin_port), ret);
   goto failed;
  }
  for (i = 1; i < min_t(unsigned int, sbi->data_slots->active_slots, 4U); i++) {
   struct dtfs_slot *slot = &sbi->data_slots->slots[i];

   mutex_lock(&slot->lock);
   slot->deadline = jiffies + msecs_to_jiffies(1500);
   (void)dtfs_connect(sbi, slot);
   mutex_unlock(&slot->lock);
  }
  pr_info("dtfs: data channel connected %pI4:%u caps=0x%x wb_frame_eff=%zu\n",
          &sbi->data_address.sin_addr.s_addr,
          ntohs(sbi->data_address.sin_port),
          READ_ONCE(sbi->data_caps), dtfs_wb_frame_max(sbi));
 }
 if (len != sizeof(stat) || be32_to_cpu(stat.kind) != 2 || be64_to_cpu(stat.ino)!=sbi->root_ino) {
  ret = -EPROTO;
  goto failed;
 }
 inode = dtfs_iget(sb, &stat);
 if (IS_ERR(inode)) {
  ret = PTR_ERR(inode);
  goto failed;
 }
 sb->s_root = d_make_root(inode);
 if (!sb->s_root) {
  ret = -ENOMEM;
  goto failed;
 }
 {
  char *name;
  mutex_lock(&dtfs_mounts_lock);
  list_add_tail(&sbi->mount_node, &dtfs_mounts);
  mutex_unlock(&dtfs_mounts_lock);
  mutex_lock(&dtfs_pool.lock);
  if (!dtfs_pool.mount_count && !dtfs_module_pinned) {
   /* P0-B self-pin: one reference for the whole load session; only a
    * clean last unmount returns it (see put_super). */
   __module_get(THIS_MODULE);
   dtfs_module_pinned = true;
  }
  list_add_tail(&sbi->pool_node, &dtfs_pool.mounts);
  dtfs_pool.mount_count++;
  pr_info("dtfs: mount mount_id=%llu mounts=%d pinned=%d refcnt=%d\n",
          sbi->mount_id, dtfs_pool.mount_count, dtfs_module_pinned ? 1 : 0,
          module_refcount(THIS_MODULE));
  mutex_unlock(&dtfs_pool.lock);
  name = kasprintf(GFP_KERNEL, "dtfs-%llu", sbi->mount_id);
  if (name) {
   sbi->dbg_dir = debugfs_create_dir(name, NULL);
   if (!IS_ERR_OR_NULL(sbi->dbg_dir))
    debugfs_create_file("stats", 0400, sbi->dbg_dir, NULL, &dtfs_stats_fops);
   /* procfs is always mounted, so the counters stay collectable even when
    * debugfs was not mounted at mount time (debugfs entries cannot be added
    * after the fact).  The probe reads whichever file exists. */
   sbi->proc_dir = proc_mkdir(name, NULL);
   if (sbi->proc_dir) {
    proc_create_data("stats", 0400, sbi->proc_dir, &dtfs_stats_proc_ops, NULL);
    proc_create_data("snapshots", 0600, sbi->proc_dir, &dtfs_snap_proc_ops, NULL);
    sbi->proc_coherence = proc_create_data("coherence", 0600, sbi->proc_dir,
                                           &dtfs_coherence_proc_ops, NULL);
    sbi->proc_limits = proc_create_data("limits", 0444, sbi->proc_dir,
                                        &dtfs_limits_proc_ops, NULL);
    sbi->proc_acl = proc_create_data("acl", 0444, sbi->proc_dir,
                                     &dtfs_acl_proc_ops, NULL);
   }
   (void)dtfs_sysfs_mount_register(sbi);
   if (IS_ERR_OR_NULL(sbi->dbg_dir) && !sbi->proc_dir)
    pr_warn("dtfs: stats dir %s not registered (debugfs unavailable, procfs refused)\n", name);
   kfree(name);
  }
 }
 dtfs_qos_sync_from_server(sbi);
 dtfs_acl_sync_from_server(sbi);
 queue_delayed_work(system_unbound_wq, &sbi->meta_trim_work,
                    msecs_to_jiffies(2000));
 queue_delayed_work(system_unbound_wq,&sbi->lease_work,30*HZ);
 queue_delayed_work(system_unbound_wq, &sbi->pool_watch_work,
                    msecs_to_jiffies(DTFS_POOL_WATCH_MS));
 /* Mount prefetch: the capability probe already ran on the warm
  * connections, so a server without DTFS_MOUNT_PREFETCH (kernel
  * dtfs_srv.ko) skips the worker entirely -- zero ops, zero side effects.
  * With the capability, mount(2) waits at most prefetch_wait_ms for the
  * directory phase; the hot-blob phase continues in the background. */
 if (sbi->prefetch_enabled && sbi->caps_done &&
     (sbi->caps_granted & DTFS_CAP_MOUNT_PREFETCH)) {
  INIT_WORK(&sbi->prefetch_work, dtfs_prefetch_work);
  sbi->prefetch_initialized = true;
  queue_work(system_unbound_wq, &sbi->prefetch_work);
  if (sbi->prefetch_wait_ms)
   wait_event_timeout(sbi->prefetch_wait,
                      READ_ONCE(sbi->prefetch_meta_done) ||
                      READ_ONCE(sbi->stopping),
                      msecs_to_jiffies(sbi->prefetch_wait_ms));
 }
 return 0;
failed:
 dtfs_put_super(sb);
 return ret;
}
static struct dentry *dtfs_mount(struct file_system_type *type, int flags, const char *dev, void *data)
{
 return mount_nodev(type, flags, data, dtfs_fill_super);
}
static struct file_system_type dtfs_type_fs = {
 .owner = THIS_MODULE, .name = "dtfs", .mount = dtfs_mount,
 .kill_sb = dtfs_kill_sb,
};
static int __init dtfs_init(void)
{
 struct dtfs_cdisk_config cfg;
 int ret = dtfs_cache_disk_module_config(&cfg);

 if (ret) {
  pr_err("dtfs: cache_disk_* module parameters rejected (%d): enable=%u path=%s percent=%u bytes=%llu min_free=%llu block=%llu\n",
         ret, dtfs_cache_disk_enable,
         dtfs_cache_disk_path ? dtfs_cache_disk_path : "(none)",
         dtfs_cache_disk_percent, dtfs_cache_disk_bytes,
         dtfs_cache_disk_min_free, dtfs_cache_disk_block);
  return ret;
 }
 if (READ_ONCE(dtfs_cache_disk_deadline_ms) > DTFS_DISK_DEADLINE_MAX_MS) {
  pr_err("dtfs: cache_disk_deadline_ms=%u out of range (0..%u)\n",
         READ_ONCE(dtfs_cache_disk_deadline_ms), DTFS_DISK_DEADLINE_MAX_MS);
  return -EINVAL;
 }
 if (READ_ONCE(dtfs_cache_disk_dirty_mem_bytes) < PAGE_SIZE ||
     READ_ONCE(dtfs_cache_disk_dirty_mem_bytes) > (1ULL << 40) ||
     READ_ONCE(dtfs_cache_disk_dirty_window_bytes) == 0) {
  pr_err("dtfs: cache_disk_dirty_* parameters out of range (mem>=%lu, window>0)\n",
         PAGE_SIZE);
  return -EINVAL;
 }
 dtfs_pool_init();
 dtfs_detect_link_mbps(true);
 /* Feature 1: bounded, low-priority digest workers (max_active caps the
  * concurrency; each worker rides the normal read path). */
 dtfs_digest_wq = alloc_workqueue("dtfs-digest",
                                  WQ_UNBOUND | WQ_MEM_RECLAIM,
                                  clamp_t(uint, READ_ONCE(dtfs_digest_workers),
                                          1U, 8U));
 if (!dtfs_digest_wq)
  return -ENOMEM;
 dtfs_sysfs_kset = kset_create_and_add("dtfs", NULL, fs_kobj);
 if (!dtfs_sysfs_kset) {
  destroy_workqueue(dtfs_digest_wq);
  dtfs_digest_wq = NULL;
  return -ENOMEM;
 }
 ret = register_filesystem(&dtfs_type_fs);
 if (ret) {
  kset_unregister(dtfs_sysfs_kset);
  dtfs_sysfs_kset = NULL;
  destroy_workqueue(dtfs_digest_wq);
  dtfs_digest_wq = NULL;
 }
 return ret;
}
static void __exit dtfs_exit(void)
{
 WARN_ON(atomic64_read(&dtfs_pool.used) != 0);
 WARN_ON(READ_ONCE(dtfs_pool.mount_count) != 0);
 if (atomic_read(&dtfs_unload_unsafe))
  pr_err("dtfs: UNLOAD UNSAFE was observed during this load; reboot before reloading\n");
 unregister_filesystem(&dtfs_type_fs);
 if (dtfs_sysfs_kset) {
  kset_unregister(dtfs_sysfs_kset);
  dtfs_sysfs_kset = NULL;
 }
 rcu_barrier();
 if (dtfs_digest_wq) {
  destroy_workqueue(dtfs_digest_wq);
  dtfs_digest_wq = NULL;
 }
 dtfs_dedup_mag_drain();
 dtfs_disk_store_exit();
 dtfs_stage_global_exit();
}
module_init(dtfs_init);
module_exit(dtfs_exit);
MODULE_LICENSE("GPL");
MODULE_AUTHOR("DTFS contributors");
MODULE_DESCRIPTION("DTFS native kernel filesystem (TCP & zero-copy local transport)");
MODULE_VERSION("0.3.0");
