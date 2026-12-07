# dtfs-gitworktree

`dtfs-git-worktree` -- reflink-template fast path for `git worktree add` on
DTFS (kernel client). P3 deliverable of the git-aware cache plan; design and
acceptance evidence in `src/dtfs/prd/git-worktree-fastpath.md`.

## Why

On DTFS every checkout file costs RPCs and bytes. The kernel client supports
whole-file `FICLONE` (`DTFS_CAP_CLONE`, destination must be an empty file), so
a new worktree can be materialised from a maintained template checkout with
one clone ioctl per unchanged file -- zero data bytes for those files. Only
the files that differ between the template tip and the requested ref are
rewritten (`git reset --hard`). Correctness is verified before the command
returns: `git status --porcelain` must be empty.

## Usage

```bash
# one-time per repository (creates a pristine checkout as a linked worktree)
dtfs-git-worktree template ensure --repo /mnt/dtfs/repo --ref main

# fast path: register metadata, clone from template, fix differences, verify
dtfs-git-worktree add /mnt/dtfs/w1 main

# control / degraded path and teardown
dtfs-git-worktree add /mnt/dtfs/w2 main --plain
dtfs-git-worktree remove /mnt/dtfs/w1 --repo /mnt/dtfs/repo
```

`add` prints stable `key=value` records (`mode=`, `files=`, `bytes=`,
`cloned=`, `copied=`, `timing ... total=`) for benchmark harnesses. Fallbacks
are explicit: a missing template (or one on a different filesystem) degrades
to a plain checkout with `note=`/`fallback_reason=` and `mode=plain`.
Worker threads default by mount regime (96 on an exclusive local-first DTFS
mount, 256 on a shared one; `--jobs` overrides).

## How it works

1. `git worktree add --no-checkout --detach <path> <commit>` -- metadata only.
2. Every path of the template tip (`git ls-tree -r`) is cloned from the
   template working tree into the new worktree, with git's own
   creation-mode rules (`0777`/`0666` under the caller's umask, so no extra
   chmod RPC is needed), preserving mtimes, symlinks and empty files. The
   per-file fallback chain is `FICLONE` -> `copy_file_range(2)` -> buffered
   read/write: the kernel client answers `FICLONE` with a whole-file CLONE
   (O(1) COW), the FUSE stack answers `FUSE_COPY_FILE_RANGE` (server-mediated
   copy, no userspace buffers), and only a filesystem that supports neither
   gets a byte copy. Counters: `cloned=` (FICLONE), `cfr=`
   (copy_file_range), `copied=` (buffered); the FICLONE errno values that
   triggered a fallback are listed in `clone_fallback_errnos=`.
3. The template's index is seeded into the new worktree and its mtime is
   bumped past the copied files' mtimes (an older index would make every
   entry racily-clean and force a full content re-hash). The worktree gets
   `core.checkStat=minimal` + `core.trustctime=false` persisted
   (`extensions.worktreeConfig`), so later `git status`/`git reset` match by
   mtime+size instead of device/inode/ctime -- the intended settings for
   clones on a network filesystem. `--no-persist-stat` keeps the relaxed
   matching internal to this tool only.
4. If the template tip differs from the requested ref, `git reset --hard`
   rewrites exactly the differing files from the object database.
5. `git status --porcelain` must be empty; template drift detected here is
   healed by one more `reset --hard` (`healed=yes`). `--fsck` additionally
   runs `git fsck --no-progress`.

Template refresh (`template ensure`) is `reset --hard` + `clean -fdx` inside
the template directory. A marker file (`.dtfs-git-template`) records the
repository; the tool refuses to touch a directory it did not create. Template
refresh takes an exclusive `flock`, copy runs take a shared one.

## Limits

- Same filesystem required between template and target (FICLONE is same-sb;
  `EXDEV` degrades to a plain checkout).
- FUSE stack: no `FICLONE` (ioctl is `ENOTTY`), so files go through
  `copy_file_range` (the daemon implements `FUSE_COPY_FILE_RANGE`) or the
  buffered copy; correctness and the byte-identical contract hold, but the
  O(1)-COW acceleration only exists on the kernel client.
- LFS payloads are treated as ordinary files; smudging stays git's business.
- `checkStat=minimal` means a size-preserving edit within the same mtime
  granule as the index entry is invisible to git until the next reset; DTFS
  stores nanosecond mtimes, so this is the same trade-off as any `minimal`
  checkout on a network filesystem.
