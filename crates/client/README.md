# DTFS client transport

HTTP JSON RPC uses a shared bounded inflight gate, total per-operation deadline,
no automatic redirects or write retries, read/write rate limits shared across
connections, and response length validation. Limits are explicit in `Config`.

Metadata and file RPCs stay on endpoint zero until an authoritative shared
namespace routing protocol is available. `chunk_owner` uses deterministic
rendezvous ownership, and `chunk` verifies SHA256 before caching immutable bytes;
this helper must be connected to a published chunk manifest before it can count
as mounted multi-server IO. It is not evidence of distributed metadata coherence.

Cache keys are immutable content identities. Bytes and entry counts are capped;
retained caller-owned results, JSON encode/decode buffers, network SDK memory and
kernel page cache are not all covered by the cache-only counter. Whole-client
memory-budget acceptance requires independent cgroup measurements and additional
admission accounting, rather than treating `cache_usage` as total memory usage.

The CLI stages uploads through upload_begin/part/commit, double-checks the local
source SHA256, and fsyncs file and parent before reporting durable success. The
probe fast path consumes and hashes source bytes before deciding it can omit the
upload. It does not pretend a normal POSIX write can compare arbitrary bytes in
constant time without reading them.
