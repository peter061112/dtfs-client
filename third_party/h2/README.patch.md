# h2 0.3.27 (local patch for kubelet UDS authority)

Upstream: https://crates.io/crates/h2/0.3.27 (MIT, see LICENSE).

Single delta in `src/server.rs::convert_poll_message`: an invalid
`:authority` value is no longer answered with RST_STREAM(PROTOCOL_ERROR).
It is dropped from the request so that the `dtfs-csi` UDS guard can rewrite
the pseudo-header to `localhost` before forwarding to the real tonic server.
This is required because kubelet's grpc-go (1.72.x) sends the URL-encoded
Unix-socket path as `:authority`, which `http::uri::Authority` rejects.

Everything else is byte-identical to the crates.io release. The workspace
uses `[patch.crates-io] h2 = { path = "third_party/h2" }`.
