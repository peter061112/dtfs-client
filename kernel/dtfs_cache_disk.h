/* SPDX-License-Identifier: GPL-2.0-only */
/* Node-level local-disk read cache: shared parameter contract (Phase 4).
 *
 * The module (kernel/dtfs.c) and the host K-unit harness
 * (kernel/tests/cache_disk_params_test.c) both compile this file, so every
 * frozen boundary of prd/local-disk-cache.md Phase 4 -- percent 1..90,
 * bytes=0 semantics, min_free/block_bytes limits, path safety and the
 * capacity/admission arithmetic -- is testable without loading the module.
 *
 * The pure functions never sleep and never touch the filesystem; the module
 * calls them from parameter validation, the mount-option parser and the
 * on-disk store (K2).  Bounds are the ones frozen by commit 1a8e9aa24.
 */
#ifndef DTFS_CACHE_DISK_H
#define DTFS_CACHE_DISK_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/errno.h>
#include <linux/log2.h>
#include <linux/string.h>
#else
#include <errno.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

typedef uint64_t u64;
typedef uint32_t u32;
typedef uint8_t u8;

static inline bool is_power_of_2(u64 n)
{
	return n && !(n & (n - 1));
}
#endif

#define DTFS_CDISK_PERCENT_MIN 1U
#define DTFS_CDISK_PERCENT_MAX 90U
#define DTFS_CDISK_PERCENT_DEFAULT 50U
/* Node-level defaults frozen by the Phase 4 design. */
#define DTFS_CDISK_MIN_FREE_DEFAULT (1ULL << 30)	/* 1 GiB */
#define DTFS_CDISK_BLOCK_DEFAULT (1ULL << 20)		/* 1 MiB */
#define DTFS_CDISK_BLOCK_MIN 4096ULL			/* one rcache page */
#define DTFS_CDISK_BLOCK_MAX (64ULL << 20)		/* 64 MiB */
/* Mount diagnostics keep a path in one page; longer paths are refused. */
#define DTFS_CDISK_PATH_MAX 4096

/* Resolved configuration for one module load or one mount.  `enabled` is the
 * module-level total switch; `path` is the node-level default or the mount
 * override (owned by the caller).  `bytes == 0` derives the cap from
 * `percent` of the backing filesystem at store-open time. */
struct dtfs_cdisk_config {
	bool enabled;
	bool verify;
	unsigned int percent;
	u64 bytes;
	u64 min_free_bytes;
	u64 block_bytes;
	const char *path;
};

/* Strict unsigned decimal: digits only, no sign, no whitespace, bounded. */
static inline int dtfs_cdisk_parse_u64(const char *s, u64 *out)
{
	u64 value = 0;
	unsigned int digits = 0;

	if (!s || !*s)
		return -EINVAL;
	for (; *s; s++) {
		u32 digit;

		if (*s < '0' || *s > '9')
			return -EINVAL;
		digit = (u32)(*s - '0');
		if (value > (~0ULL - digit) / 10)
			return -EINVAL;
		value = value * 10 + digit;
		if (++digits > 20)
			return -EINVAL;
	}
	*out = value;
	return 0;
}

/* Only the literal spellings the design froze: true / false. */
static inline int dtfs_cdisk_parse_bool(const char *s, bool *out)
{
	if (!s)
		return -EINVAL;
	if (!strcmp(s, "true")) {
		*out = true;
		return 0;
	}
	if (!strcmp(s, "false")) {
		*out = false;
		return 0;
	}
	return -EINVAL;
}

static inline int dtfs_cdisk_parse_percent(const char *s, unsigned int *out)
{
	u64 value;
	int ret = dtfs_cdisk_parse_u64(s, &value);

	if (ret)
		return ret;
	if (value < DTFS_CDISK_PERCENT_MIN || value > DTFS_CDISK_PERCENT_MAX)
		return -EINVAL;
	*out = (unsigned int)value;
	return 0;
}

/* Absolute, pre-created root handed in by the mount helper.  Refuse anything
 * the kernel would have to normalise: commas (mount data is comma-separated),
 * "..", empty components, trailing separators and control bytes. */
static inline bool dtfs_cdisk_path_valid(const char *path)
{
	size_t len, i;

	if (!path || path[0] != '/')
		return false;
	len = strlen(path);
	if (!len || len >= DTFS_CDISK_PATH_MAX)
		return false;
	if (len > 1 && path[len - 1] == '/')
		return false;
	for (i = 0; i < len; i++) {
		unsigned char c = (unsigned char)path[i];

		if (c < 0x20 || c == 0x7f || c == ',')
			return false;
		if (c == '/' && i + 1 < len && path[i + 1] == '/')
			return false;
	}
	for (i = 1; i + 1 < len; i++) {
		if (path[i - 1] == '/' && path[i] == '.' && path[i + 1] == '.' &&
		    (i + 2 == len || path[i + 2] == '/'))
			return false;
	}
	return true;
}

/* One validator for module parameters, mount overrides and the K-unit. */
static inline int dtfs_cdisk_validate(const struct dtfs_cdisk_config *cfg)
{
	if (!cfg)
		return -EINVAL;
	if (cfg->percent < DTFS_CDISK_PERCENT_MIN ||
	    cfg->percent > DTFS_CDISK_PERCENT_MAX)
		return -EINVAL;
	if (cfg->block_bytes < DTFS_CDISK_BLOCK_MIN ||
	    cfg->block_bytes > DTFS_CDISK_BLOCK_MAX)
		return -EINVAL;
	if (!is_power_of_2(cfg->block_bytes))
		return -EINVAL;
	if (cfg->bytes) {
		/* An absolute cap below one entry or at/below the free-space
		 * floor can never admit: reject the combination up front. */
		if (cfg->bytes < cfg->block_bytes)
			return -EINVAL;
		if (cfg->min_free_bytes >= cfg->bytes)
			return -EINVAL;
	}
	if (cfg->path && !dtfs_cdisk_path_valid(cfg->path))
		return -EINVAL;
	if (cfg->enabled && !cfg->path)
		return -EINVAL;
	return 0;
}

/* Effective cap = min(absolute bytes when nonzero, percent of fs total). */
static inline u64 dtfs_cdisk_effective_capacity(u64 fs_total, u64 bytes,
						unsigned int percent)
{
	u64 pct = fs_total / 100 * percent +
		  (fs_total % 100) * percent / 100;

	if (bytes && bytes < pct)
		return bytes;
	return pct;
}

/* Admission against the node cap; `need` is one entry. */
static inline bool dtfs_cdisk_fits(u64 used, u64 capacity, u64 need)
{
	return used <= capacity && need <= capacity - used;
}

/* Admission against the free-space floor; overflow-safe. */
static inline bool dtfs_cdisk_min_free_ok(u64 fs_free, u64 min_free, u64 need)
{
	return fs_free >= min_free && fs_free - min_free >= need;
}

#endif /* DTFS_CACHE_DISK_H */
