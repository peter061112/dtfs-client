# DTFS FUSE adapter

`dtfs mount MOUNTPOINT --root /path --driver fuse` is a real, foreground FUSE mount.
The filesystem subtype is `fuse.dtfs`; CSI must verify mountinfo before reporting a
successful stage. File handles and inodes are server identities, not local disk
proxy files. IO uses a fixed 8-worker pool with 32 queued requests, each ≤1 MiB.
Queue overflow returns EAGAIN. Metadata cache and retained directory entries have
an explicit entry cap; directory snapshots retain stable cookies until release.

No remote-lock capability is advertised. fuser 0.14.0 documents that the Linux
kernel implements local file locking when those callbacks are not implemented.
This matches the PRD's single-mount locking scope and is not a distributed lock.
No writeback-cache capability is advertised. Cached mapping uses normal kernel
page cache; deployment must account for and cap that memory. The userspace chunk
cache limit alone does not bound the complete mount's kernel memory footprint.
Explicit O_DIRECT opens request FOPEN_DIRECT_IO.

Implemented callbacks include lookup, inode stat/setattr, create/open/close,
read/write/flush/fsync, mkdir/rmdir/unlink, hard/symbolic links, rename flags,
directory snapshots, xattrs, access, statfs, fallocate, seek-data/hole RPC,
bounded copy_file_range fallback, and bounded file flag/version ioctl forwarding.
Remote RPC errors propagate as Linux errno values.

Unresolved protocol/API requirements are not silently marked supported:

- Binary POSIX names require a binary-name RPC; current UTF-8-only path protocol
  returns EILSEQ. It cannot pass the full PRD binary-name requirement.
- fuser 0.14.0's Filesystem trait and opcode dispatcher do not expose TMPFILE;
  O_TMPFILE needs a newer or maintained extension, not a synthetic visible name.
- Native kernel mounting is a separate implementation; this library cannot serve
  as evidence that a DTFS native kernel client works.
- Actual kernel page-cache limits, mappings, locks, event notifications and errno
  parity require exclusive-node ext4 comparison. No such runtime evidence exists
  merely because this adapter compiles.

For dedicated-node multi-UID acceptance, mount explicitly with
`dtfs mount ... --allow-other=true`; the default remains owner-only. The kernel
still enforces `DefaultPermissions`, and initialization now negotiates
`FUSE_POSIX_ACL` so a named-user ACL is not incorrectly rejected by mode.other.
The server must implement atomic `create_open -> {stat, fh, created}` and apply
`umask` only when no default ACL supplies inherited permissions. FUSE does not
advertise `FUSE_ATOMIC_O_TRUNC`; the fuser 0.14 setattr callback does not expose an
`ATTR_OPEN` reason, so it must not fabricate the native protocol's ATTR_OPEN bit.

## Mount backend and filesystem identity

The crate explicitly enables fuser's official `libfuse` feature and requires
`pkg-config fuse3 >= 3.0` at build time. The Camel-prepared builder therefore needs
`libfuse3-dev` and `pkg-config`; the runtime image needs the matching libfuse3
shared library. A build fails rather than silently falling back to libfuse2.

This choice fixes an observed mount identity failure: fuser 0.14's pure root
mount path passed the constant filesystem type `fuse`, despite
`MountOption::Subtype("dtfs")`. The libfuse path forwards `-o subtype=dtfs` to
`fuse_session_mount`; libfuse's Linux mounting code uses `fuse.dtfs` as the mount
filesystem type. See the [libfuse 3.14 mount implementation](https://github.com/libfuse/libfuse/blob/fuse-3.14.0/lib/mount.c).

No `AutoUnmount` option is added. The daemon remains foreground and the operator
controls its lifecycle. The strict real-node acceptance remains unchanged:
`findmnt -T MOUNTPOINT -n -o FSTYPE` must be exactly `fuse.dtfs`, with the actual
mount root and configured permission options verified. An options-only unit test
cannot prove the kernel mount type; the existing functional guard is the
regression gate for this observed failure.
