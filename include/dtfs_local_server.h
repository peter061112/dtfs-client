/* SPDX-License-Identifier: Apache-2.0 */
/*
 * DTFS Local Server Zero-Copy C-ABI (`libdtfs_local_server.so`).
 *
 * Defines the versioned, symbol-whitelisted C-ABI exposed by the stripped
 * local-only server library (`libdtfs_local_server.so`) so open-source DTFS
 * clients (`dtfs-fuse`, `dtfs-clientd`, `dtfs` CLI) can run a full-featured,
 * zero-network single-node filesystem in-process without TCP/HTTP2/gRPC
 * loopback framing or data copies.
 *
 * Ownership & Error Contract:
 *   - All functions returning `int32_t` return `0` on success or a negative
 *     Linux errno (e.g., `-ENOENT`, `-EACCES`, `-EDQUOT`, `-ENOSPC`, `-EINVAL`).
 *   - Input `DtfsSliceC` buffers are borrowed only for the duration of the call.
 *   - Output `DtfsOwnedBufC` buffers are allocated by `libdtfs_local_server.so`
 *     and MUST be released with `dtfs_local_buf_free()`.
 *   - Output `DtfsListCookieOutC` pages MUST be released with
 *     `dtfs_local_list_cookie_free()`.
 *   - Callers MUST check `dtfs_local_abi_version() == DTFS_LOCAL_ABI_VERSION`
 *     immediately after `dlopen()` before invoking any other entry point.
 */
#ifndef DTFS_LOCAL_SERVER_H
#define DTFS_LOCAL_SERVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Frozen ABI version for v0.3.0 (major=0x0003, minor=0x0000). */
#define DTFS_LOCAL_ABI_VERSION (0x00030000U)

/* Opaque handle representing a running in-process local DTFS server instance. */
typedef struct DtfsLocalHandle DtfsLocalHandle;

/* Borrowed immutable byte slice (caller-owned, valid for call duration). */
typedef struct DtfsSliceC {
    const uint8_t *ptr;
    size_t len;
} DtfsSliceC;

/* Library-owned heap byte buffer; caller must pass to dtfs_local_buf_free(). */
typedef struct DtfsOwnedBufC {
    uint8_t *ptr;
    size_t len;
    size_t cap;
} DtfsOwnedBufC;

/* Inode kind codes matching proto/fuse/v1/fuse.proto. */
enum DtfsKindC {
    DTFS_KIND_FILE    = 1,
    DTFS_KIND_DIR     = 2,
    DTFS_KIND_SYMLINK = 3,
    DTFS_KIND_FIFO    = 4,
    DTFS_KIND_SOCKET  = 5,
    DTFS_KIND_CHAR    = 6,
    DTFS_KIND_BLOCK   = 7,
};

/* Xattr presence hint matching proto/fuse/v1/fuse.proto. */
enum DtfsXattrHintC {
    DTFS_XATTR_HINT_UNKNOWN = 0,
    DTFS_XATTR_HINT_NONE    = 1,
    DTFS_XATTR_HINT_PRESENT = 2,
};

/* Fixed-width inode metadata structure (zero-copy across FFI boundary). */
typedef struct DtfsStatC {
    uint64_t ino;
    uint64_t size;
    uint64_t rdev;
    uint64_t atime_ns;
    uint64_t mtime_ns;
    uint64_t ctime_ns;
    uint64_t generation;
    uint32_t mode;
    uint32_t uid;
    uint32_t gid;
    uint32_t nlink;
    uint32_t kind;        /* enum DtfsKindC */
    uint32_t xattr_hint;  /* enum DtfsXattrHintC */
    uint32_t reserved;
} DtfsStatC;

/* One stable-cookie directory entry returned by dtfs_local_list_cookie(). */
typedef struct DtfsCookieEntryC {
    uint64_t cookie;
    DtfsStatC stat;
    const uint8_t *name_ptr;
    uint32_t name_len;
    uint32_t reserved;
} DtfsCookieEntryC;

/* Paginated directory listing owned by the library; free via dtfs_local_list_cookie_free(). */
typedef struct DtfsListCookieOutC {
    DtfsCookieEntryC *entries;
    size_t count;
    uint64_t next_cookie;
    bool eof;
    uint8_t reserved[7];
    /* Opaque backing arena pointer managed exclusively by libdtfs_local_server.so. */
    void *internal_arena;
} DtfsListCookieOutC;

/* Filesystem usage statistics returned by dtfs_local_statfs(). */
typedef struct DtfsStatFsC {
    uint64_t blocks;
    uint64_t bfree;
    uint64_t bavail;
    uint64_t files;
    uint64_t ffree;
    uint32_t bsize;
    uint32_t namelen;
} DtfsStatFsC;

/* In-process invalidation / policy event kinds. */
enum DtfsInvalEventKindC {
    DTFS_INVAL_ENTRY_CHANGED  = 1,
    DTFS_INVAL_INODE_DATA     = 2,
    DTFS_INVAL_INODE_ATTR     = 3,
    DTFS_INVAL_FULL_RESYNC    = 4,
    DTFS_INVAL_POLICY_CHANGED = 5,
};

/* Event payload delivered synchronously or asynchronously to registered callback. */
typedef struct DtfsInvalEventC {
    uint64_t seq;
    uint64_t parent_ino;
    uint64_t ino;
    uint64_t replaced_ino;
    uint64_t new_gen;
    uint32_t kind;        /* enum DtfsInvalEventKindC */
    uint32_t name_len;
    const uint8_t *name_ptr; /* valid only during callback invocation */
} DtfsInvalEventC;

/* Callback registered by client via dtfs_local_register_inval_cb(). */
typedef void (*DtfsInvalCallback)(void *ctx, const DtfsInvalEventC *ev);

/* ============================================================================
 * 1. ABI Discovery & Lifecycle
 * ============================================================================ */

/* Returns DTFS_LOCAL_ABI_VERSION compiled into libdtfs_local_server.so. */
uint32_t dtfs_local_abi_version(void);

/*
 * Instantiate a local-only DTFS metadata & cache server from JSON config.
 * Remote TCP listeners are strictly compiled out (`--features local-only`).
 * On error, writes an optional NUL-terminated diagnostic into err_buf (if non-NULL).
 */
int32_t dtfs_local_create(const char *config_json,
                          size_t config_len,
                          DtfsLocalHandle **out_handle,
                          char *err_buf,
                          size_t err_cap);

/* Flush metadata checkpoint, quiesce background workers, and prepare for exit. */
int32_t dtfs_local_shutdown(DtfsLocalHandle *handle);

/* Free handle and all associated resources (safe to pass NULL). */
void dtfs_local_destroy(DtfsLocalHandle *handle);

/* Release a DtfsOwnedBufC allocated by any dtfs_local_* function. */
void dtfs_local_buf_free(DtfsOwnedBufC buf);

/* Release a DtfsListCookieOutC populated by dtfs_local_list_cookie(). */
void dtfs_local_list_cookie_free(DtfsListCookieOutC *page);

/* ============================================================================
 * 2. Zero-Copy Metadata Operations
 * ============================================================================ */

int32_t dtfs_local_stat(DtfsLocalHandle *h,
                        uint64_t ino,
                        uint32_t uid,
                        uint32_t gid,
                        DtfsStatC *out_stat);

int32_t dtfs_local_lookup(DtfsLocalHandle *h,
                          uint64_t parent,
                          DtfsSliceC name,
                          uint32_t uid,
                          uint32_t gid,
                          DtfsStatC *out_stat);

int32_t dtfs_local_list_cookie(DtfsLocalHandle *h,
                               uint64_t dir_ino,
                               uint64_t cookie,
                               uint32_t limit,
                               uint32_t uid,
                               uint32_t gid,
                               DtfsListCookieOutC *out_page);

/* create_open, mkdir and mknod accept ordinary Linux modes. FUSE v2 may
 * carry the masked-out rwx bits in mode[24:16] when mode[31:25] == 0x2d.
 * The low 16 bits always contain the conservative, umask-applied mode.
 * See dtfs_proto_types::fuse_create_mode for default ACL inheritance. */
int32_t dtfs_local_create_open(DtfsLocalHandle *h,
                               uint64_t parent,
                               DtfsSliceC name,
                               uint32_t mode,
                               uint32_t flags,
                               uint32_t uid,
                               uint32_t gid,
                               DtfsStatC *out_stat,
                               uint64_t *out_fh,
                               bool *out_created);

int32_t dtfs_local_open(DtfsLocalHandle *h,
                        uint64_t ino,
                        uint32_t flags,
                        uint32_t uid,
                        uint32_t gid,
                        uint64_t *out_fh);

int32_t dtfs_local_close_batch(DtfsLocalHandle *h,
                               const uint64_t *fhs,
                               size_t count);

int32_t dtfs_local_mkdir(DtfsLocalHandle *h,
                         uint64_t parent,
                         DtfsSliceC name,
                         uint32_t mode,
                         uint32_t uid,
                         uint32_t gid,
                         DtfsStatC *out_stat);

int32_t dtfs_local_mknod(DtfsLocalHandle *h,
                         uint64_t parent,
                         DtfsSliceC name,
                         uint32_t mode,
                         uint32_t rdev,
                         uint32_t uid,
                         uint32_t gid,
                         DtfsStatC *out_stat);

int32_t dtfs_local_symlink(DtfsLocalHandle *h,
                           uint64_t parent,
                           DtfsSliceC name,
                           DtfsSliceC target,
                           uint32_t uid,
                           uint32_t gid,
                           DtfsStatC *out_stat);

int32_t dtfs_local_readlink(DtfsLocalHandle *h,
                            uint64_t ino,
                            uint32_t uid,
                            uint32_t gid,
                            DtfsOwnedBufC *out_target);

int32_t dtfs_local_link(DtfsLocalHandle *h,
                        uint64_t ino,
                        uint64_t new_parent,
                        DtfsSliceC new_name,
                        uint32_t uid,
                        uint32_t gid,
                        DtfsStatC *out_stat);

int32_t dtfs_local_unlink(DtfsLocalHandle *h,
                          uint64_t parent,
                          DtfsSliceC name,
                          bool is_dir,
                          uint32_t uid,
                          uint32_t gid);

int32_t dtfs_local_rename(DtfsLocalHandle *h,
                          uint64_t old_parent,
                          DtfsSliceC old_name,
                          uint64_t new_parent,
                          DtfsSliceC new_name,
                          uint32_t flags,
                          uint32_t uid,
                          uint32_t gid);

int32_t dtfs_local_setattr(DtfsLocalHandle *h,
                           uint64_t ino,
                           uint64_t fh,
                           uint32_t valid,
                           uint32_t mode,
                           uint32_t uid,
                           uint32_t gid,
                           uint64_t size,
                           uint64_t atime_ns,
                           uint64_t mtime_ns,
                           uint32_t caller_uid,
                           uint32_t caller_gid,
                           DtfsStatC *out_stat);

int32_t dtfs_local_truncate(DtfsLocalHandle *h,
                            uint64_t ino,
                            uint64_t fh,
                            uint64_t size,
                            uint32_t uid,
                            uint32_t gid,
                            DtfsStatC *out_stat);

int32_t dtfs_local_fallocate(DtfsLocalHandle *h,
                             uint64_t ino,
                             uint64_t fh,
                             uint64_t offset,
                             uint64_t len,
                             uint32_t mode,
                             uint32_t uid,
                             uint32_t gid);

int32_t dtfs_local_lseek(DtfsLocalHandle *h,
                         uint64_t ino,
                         uint64_t fh,
                         uint64_t offset,
                         uint32_t whence,
                         uint32_t uid,
                         uint32_t gid,
                         uint64_t *out_offset);

int32_t dtfs_local_clone_file(DtfsLocalHandle *h,
                              uint64_t src_ino,
                              uint64_t src_fh,
                              uint64_t dst_ino,
                              uint64_t dst_fh,
                              uint32_t uid,
                              uint32_t gid,
                              DtfsStatC *out_stat);

int32_t dtfs_local_fsync(DtfsLocalHandle *h,
                         uint64_t ino,
                         uint64_t fh,
                         bool data_only,
                         uint32_t uid,
                         uint32_t gid);

int32_t dtfs_local_statfs(DtfsLocalHandle *h,
                          uint64_t ino,
                          uint32_t uid,
                          uint32_t gid,
                          DtfsStatFsC *out_statfs);

int32_t dtfs_local_getxattr(DtfsLocalHandle *h,
                            uint64_t ino,
                            DtfsSliceC name,
                            uint32_t uid,
                            uint32_t gid,
                            DtfsOwnedBufC *out_val);

int32_t dtfs_local_setxattr(DtfsLocalHandle *h,
                            uint64_t ino,
                            DtfsSliceC name,
                            DtfsSliceC val,
                            uint32_t flags,
                            uint32_t uid,
                            uint32_t gid);

int32_t dtfs_local_listxattr(DtfsLocalHandle *h,
                             uint64_t ino,
                             uint32_t uid,
                             uint32_t gid,
                             DtfsOwnedBufC *out_nul_names);

int32_t dtfs_local_removexattr(DtfsLocalHandle *h,
                               uint64_t ino,
                               DtfsSliceC name,
                               uint32_t uid,
                               uint32_t gid);

int32_t dtfs_local_access(DtfsLocalHandle *h,
                          uint64_t ino,
                          uint32_t mask,
                          uint32_t uid,
                          uint32_t gid);

int32_t dtfs_local_tmpfile(DtfsLocalHandle *h,
                           uint64_t parent,
                           uint32_t mode,
                           uint32_t umask,
                           uint32_t uid,
                           uint32_t gid,
                           DtfsStatC *out_stat,
                           uint64_t *out_fh);

/* ============================================================================
 * 3. Direct Object-Storage Data-Plane Authority (In-Process JSON Wire)
 *
 * Payloads match the frozen `dtfs-proto-types::direct` schemas so clients reuse
 * their existing Direct-BOS data engine (`BosPool`, `DataEngine`, `CacheManager`)
 * without any HTTP socket round-trip.
 * ============================================================================ */

/* Returns serialized `DirectStorageLayout` JSON into *out_json. */
int32_t dtfs_local_get_layout(DtfsLocalHandle *h, DtfsOwnedBufC *out_json);

/* Input: `DirectCheckDigestsRequest` JSON; Output: `DirectCheckDigestsReply` JSON. */
int32_t dtfs_local_check_digests(DtfsLocalHandle *h,
                                 DtfsSliceC req_json,
                                 DtfsOwnedBufC *out_json);

/* Input: `DirectReadPlanBatchRequest` JSON; Output: `DirectReadPlanBatchReply` JSON. */
int32_t dtfs_local_read_plan_batch(DtfsLocalHandle *h,
                                   DtfsSliceC req_json,
                                   DtfsOwnedBufC *out_json);

/* Input: `DirectCommitBatchRequest` JSON; Output: `DirectCommitBatchReply` JSON. */
int32_t dtfs_local_commit_batch(DtfsLocalHandle *h,
                                DtfsSliceC req_json,
                                DtfsOwnedBufC *out_json);

/* Input: `DirectUploadLeaseRequest` JSON; Output: `DirectUploadLeaseReply` JSON. */
int32_t dtfs_local_upload_lease(DtfsLocalHandle *h,
                                DtfsSliceC req_json,
                                DtfsOwnedBufC *out_json);

/* ============================================================================
 * 4. In-Process Coherence / Invalidation Callback
 * ============================================================================ */

/* Register or clear (cb == NULL) the direct invalidation callback. */
int32_t dtfs_local_register_inval_cb(DtfsLocalHandle *h,
                                     DtfsInvalCallback cb,
                                     void *ctx);

#ifdef __cplusplus
} /* extern "C" */
#endif

#endif /* DTFS_LOCAL_SERVER_H */
