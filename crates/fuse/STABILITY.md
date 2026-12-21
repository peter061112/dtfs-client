# FUSE transport admission and compatibility

The native v2 client negotiates the kernel FUSE protocol instead of rejecting a
host by its kernel release string. Linux 5.15 uses ABI 7.34 and a 16-byte INIT
request; extended flags, passthrough and kernel request timeouts are unavailable
unless the kernel advertises them. The v2 engine speaks the wire ABI directly;
`fusermount3` remains the preferred unprivileged mount helper. The legacy engine
uses `fuser` with libfuse support.

The standalone `dtfs mount` process can use classic io_uring for `/dev/fuse`
with `--fuse-io-uring auto|on`. Setup requires
`IORING_FEAT_POLL_32BITS` and falls back to the blocking reader when the
kernel or its policy refuses setup. Every linked poll has a readiness CQE
and its linked read has a separate completion. Each worker tracks at most
11 original operations in a fixed bitmask, including eight reply slots.
A read plus eight queued replies can borrow up to nine negotiated frame
buffers' worth of bytes. Larger replies take the existing synchronous path.

Before a worker returns or unwinds, the issuing thread cancels pending polls
and reads, gives queued replies a chance to finish, and consumes the original
completion for every borrowed buffer. Shutdown drives deferred work with
`GETEVENTS` and a zero minimum completion count. If the bounded two-second
drain cannot prove retirement of a borrowed read or write, the standalone
mount process exits with status 74 without running buffer destructors or
generating a core dump. Embedded users of `FuseSession::new`, `mount_v2`
and the asynchronous mount APIs use blocking classic readers. A dedicated
process can explicitly opt into this shutdown behavior with `mount_v2_daemon`.
[Cancellation completion semantics](https://man7.org/linux/man-pages/man3/io_uring_prep_cancel64.3.html) · [Deferred task completion](https://man7.org/linux/man-pages/man2/io_uring_setup.2.html)

`--fuse-io-uring off` selects blocking reads. The live worker counts are
available as `dev_fuse_uring_workers` and `dev_fuse_blocking_workers` in
`/debug/caps` and as `dtfs_fuse_dev_uring_workers` and
`dtfs_fuse_dev_blocking_workers` in Prometheus.

Native `FUSE_OVER_IO_URING` remains experimental. Enabling its protocol
requires a parallel classic interrupt reader and an aggregate budget for the
registered payload buffers.

The ordinary transport admits an asynchronous request before copying its body
or transferring ownership of its read buffer. `FuseSessionConfig` defaults to
256 ordinary requests, with an effective ceiling of `128 MiB / read_buffer_size`
(127 requests for 1 MiB writes, 31 for 4 MiB writes on 4 KiB-page hosts; each
buffer includes two extra pages). Exhaustion returns `ENOMEM`
and increments `dtfs_fuse_request_admission_rejects_total`. This is a safety
boundary, not a successful normal-workload result: a normal soak must record
zero rejections.

Release/flush/fsync operations have a separate 64-request reserve. If that
reserve is exhausted, a reader handles cleanup itself; there are at most 32
readers, so this cannot create an unbounded
cleanup task queue. `dtfs_fuse_request_cleanup_inline_total` records that path.
Inline cleanup is tracked during draining and is not cancelled by an additional
transport timeout: release owns resources across awaits. Underlying handler/RPC
deadlines still apply; this is a memory bound, not a total cleanup latency guarantee.
FORGET and INTERRUPT remain inline and do not wait for ordinary admission.
When both cleanup reserves and all reader fallbacks are occupied, readers can
wait for cleanup. Recovery then depends on handler deadlines or an external
watchdog aborting only the affected mount connection.
Cancelled-open rollback uses the same bounded cleanup reserve. All task permits
return on completion, panic or cancellation through RAII.

`dtfs_fuse_request_inflight_limit` and `dtfs_fuse_request_cleanup_limit` expose
the active limits. These bound transport work, not total process RSS: data,
metadata, directory and allocator caches have their own budgets. Cgroup memory
and process limits are still required to isolate a mount from its host.

Protocol compatibility does not imply binary compatibility. Current Ubuntu
24.04-built releases reference `GLIBC_2.39`; a Linux 5.15 host with an older
glibc needs a compatible build and a real mount/IO/crash test. A synthetic
7.34 negotiation test is not a host acceptance receipt.

Kernel references:

- [Linux 5.15 FUSE connections, abort and isolation](https://docs.kernel.org/5.15/filesystems/fuse.html)
- [Native FUSE-over-io_uring limitations and setup](https://docs.kernel.org/filesystems/fuse/fuse-io-uring.html)
- [libfuse userspace APIs](https://libfuse.github.io/doxygen/)
