/* SPDX-License-Identifier: GPL-2.0-only */
/*
 * DTFS in-kernel zero-copy local transport ABI v1.
 *
 * Contract between the open-source kernel client (`dtfs.ko`, mounted with
 * `-o transport=local`) and the stripped local-only kernel server module
 * (`dtfs_srv_local.ko`).
 *
 * `dtfs_srv_local.ko` is compiled with `DTFS_SRV_LOCAL_ONLY=1` (zero TCP/IP
 * listeners, zero kernel socket imports) and exports ONLY ONE GPL symbol:
 *
 *     EXPORT_SYMBOL_GPL(dtfs_local_transport_ops_v1);
 *
 * `dtfs.ko` discovers this table dynamically via `symbol_get(dtfs_local_transport_ops_v1)`,
 * pins `ops->owner` via `try_module_get`, and invokes metadata RPCs and
 * zero-copy `struct page **` read/write transfers directly in kernel space
 * without loopback TCP `sk_buff` or staging copies.
 */
#ifndef DTFS_LOCAL_TRANSPORT_H
#define DTFS_LOCAL_TRANSPORT_H

#include <linux/types.h>
#ifdef __KERNEL__
#include <linux/build_bug.h>
#include <linux/mm_types.h>
#include <linux/module.h>
#include <linux/stddef.h>
#else
#include <stddef.h>
#include <sys/types.h>
struct module;
struct page;
#ifndef BUILD_BUG_ON
#define BUILD_BUG_ON(condition) _Static_assert(!(condition), #condition)
#endif
#endif

#include "dtf1_proto.h"

/* Frozen ABI version: major 0x0003 (v0.3.x), minor 0x0001. */
#define DTFS_LOCAL_TRANSPORT_ABI_V1 0x00030001U
#define DTFS_LOCAL_TRANSPORT_SYMBOL "dtfs_local_transport_ops_v1"

/* Session open flags (struct dtfs_local_open_args.flags). */
#define DTFS_LOCAL_OPEN_F_RDONLY    (1U << 0)
#define DTFS_LOCAL_OPEN_F_EXCLUSIVE (1U << 1)

/* Opaque session handle allocated by dtfs_srv_local.ko on open_session(). */
struct dtfs_local_session;

/* Parameters supplied by dtfs.ko when opening a local-transport mount session. */
struct dtfs_local_open_args {
	__u32 abi_version;       /* must equal DTFS_LOCAL_TRANSPORT_ABI_V1 */
	__u32 flags;             /* DTFS_LOCAL_OPEN_F_* */
	__u64 mount_id;          /* unique per-mount identifier */
	__u32 owner_tgid;        /* mounting task tgid */
	__u32 mount_uid;         /* mounting uid in init_user_ns */
	__u64 owner_pidns;       /* mounting pid namespace inode number */
	__u32 client_caps;       /* requested DTFS_CAP_* bitmask */
	__u32 root_subpath_len;  /* byte length of root_subpath (0 = "/") */
	const char *root_subpath; /* optional mount subpath (not NUL-required) */
};

/*
 * Synchronous in-kernel DTF1 RPC descriptor bypassing TCP framing.
 *
 * All scalar fields are in host byte order; optional payloads (`in_buf` and
 * `out_buf`) retain the exact frozen DTF1 wire payload layout from
 * `dtf1_proto.h` so command codecs are shared cleanly.
 */
struct dtfs_local_req {
	__u16 opcode;            /* enum dtfs_opcode */
	__u16 reserved;          /* must be zero */
	__u32 flags;             /* opcode-specific request flags */
	__u64 ino;               /* target inode number */
	__u64 fh;                /* open handle (0 for stateless ops) */
	__u64 offset;            /* byte offset / cursor / expected generation */
	__u64 size;              /* length / mtime / limit */
	const void *in_buf;      /* optional request payload */
	__u32 in_len;            /* request payload byte length */
	__u32 out_cap;           /* capacity of caller-provided out_buf */
	void *out_buf;           /* optional reply payload buffer */
	__u32 out_len;           /* filled by server: reply payload byte length */
	__s32 status;            /* filled by server: 0 or negative Linux errno */
};

/* Coherence / invalidation event kinds delivered via dtfs_coherence_cb_t. */
enum dtfs_local_coherence_kind {
	DTFS_LOCAL_EV_ENTRY_CHANGED  = 1,
	DTFS_LOCAL_EV_INODE_DATA     = 2,
	DTFS_LOCAL_EV_INODE_ATTR     = 3,
	DTFS_LOCAL_EV_FULL_RESYNC    = 4,
	DTFS_LOCAL_EV_POLICY_CHANGED = 5,
};

struct dtfs_local_coherence_ev {
	__u64 seq;
	__u64 parent_ino;
	__u64 ino;
	__u64 replaced_ino;
	__u64 new_gen;
	__u32 kind;              /* enum dtfs_local_coherence_kind */
	__u32 name_len;
	const char *name;        /* valid only for the duration of the callback */
};

/*
 * Direct in-kernel invalidation callback invoked by dtfs_srv_local.ko.
 * Must not sleep if invoked under spinlock; implementations should either
 * apply lockless invalidations or enqueue bounded work on the mount's wq.
 */
typedef void (*dtfs_coherence_cb_t)(void *ctx,
				    const struct dtfs_local_coherence_ev *ev);

/*
 * Sole exported ops table of `dtfs_srv_local.ko`.
 *
 * Every function pointer except `close_session` returns 0 (or non-negative
 * byte count for `read_pages`/`write_pages`) on success, or a negative Linux
 * errno on failure.
 */
struct dtfs_local_transport_ops {
	__u32 abi_version;       /* DTFS_LOCAL_TRANSPORT_ABI_V1 */
	__u32 flags;             /* reserved (0 in v1) */
	struct module *owner;    /* THIS_MODULE of dtfs_srv_local.ko */

	/* Open and close a local mount session (process context, may sleep). */
	int (*open_session)(const struct dtfs_local_open_args *args,
			    struct dtfs_local_session **out_sess,
			    __u32 *out_granted_caps);
	void (*close_session)(struct dtfs_local_session *sess);

	/* Synchronous metadata / control RPC without socket framing. */
	int (*rpc_call)(struct dtfs_local_session *sess,
			struct dtfs_local_req *req);

	/*
	 * Zero-copy page-array data transfer directly into/out of server
	 * extent trees / local cache.  @pages holds @nr_pages referenced
	 * pages covering [@off, @off + @len) starting at @page_off inside
	 * pages[0].  Returns bytes transferred or negative errno.
	 */
	ssize_t (*read_pages)(struct dtfs_local_session *sess,
			      __u64 ino, __u64 fh, __u64 off,
			      struct page **pages, unsigned int nr_pages,
			      unsigned int page_off, size_t len, __u32 flags);
	ssize_t (*write_pages)(struct dtfs_local_session *sess,
			       __u64 ino, __u64 fh, __u64 off,
			       struct page **pages, unsigned int nr_pages,
			       unsigned int page_off, size_t len,
			       __u32 flags, __u64 mtime_ns);

	/* Register or clear (cb == NULL) the direct invalidation callback. */
	int (*set_coherence_cb)(struct dtfs_local_session *sess,
				dtfs_coherence_cb_t cb, void *ctx);
};

/* Sole symbol exported by dtfs_srv_local.ko via EXPORT_SYMBOL_GPL. */
extern const struct dtfs_local_transport_ops dtfs_local_transport_ops_v1;

static inline void dtfs_local_transport_build_asserts(void)
{
	BUILD_BUG_ON(DTFS_LOCAL_TRANSPORT_ABI_V1 != 0x00030001U);
	BUILD_BUG_ON(offsetof(struct dtfs_local_transport_ops, abi_version) != 0);
	BUILD_BUG_ON(offsetof(struct dtfs_local_transport_ops, flags) != 4);
	BUILD_BUG_ON(offsetof(struct dtfs_local_transport_ops, owner) != 8);
	BUILD_BUG_ON(offsetof(struct dtfs_local_open_args, abi_version) != 0);
	BUILD_BUG_ON(offsetof(struct dtfs_local_open_args, mount_id) != 8);
	BUILD_BUG_ON(offsetof(struct dtfs_local_req, opcode) != 0);
	BUILD_BUG_ON(offsetof(struct dtfs_local_req, ino) != 8);
}

#endif /* DTFS_LOCAL_TRANSPORT_H */
