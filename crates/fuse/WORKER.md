# Single-node S3 workspace

`dtfs-worker` mounts one private bucket prefix through Linux FUSE. It runs in the foreground and uses the public client code only. A DTFS server, metadata service, gateway, kernel module and local-server shared library are unnecessary. Its on-bucket format is independent of the distributed DTFS namespace. Use a fresh prefix exclusively for this worker.

## Install

Use Rust 1.95, pkg-config, libfuse3 development headers, fusermount3 and a user with access to /dev/fuse. On Debian or Ubuntu the relevant system packages are pkg-config, libfuse3-dev and fuse3. From the client repository root, with the locked Cargo dependencies available, run

```sh
cargo build --locked --release -p dtfs-fuse --bin dtfs-worker
install -Dm755 "${CARGO_TARGET_DIR:-target}/release/dtfs-worker" "$HOME/.local/bin/dtfs-worker"
export PATH="$HOME/.local/bin:$PATH"
umask 077
mkdir -p "$HOME/.config/dtfs-worker" "$HOME/workspace"
```

## Prepare access

Use a dedicated identity with GetObject and PutObject access under the chosen prefix's `worker-v1/` only. The worker never lists the bucket or deletes objects. Avoid lifecycle expiration for referenced chunks and the manifest. Have your secret manager create a local JSON credentials file with two string fields, `access_key` and `secret_key`. Use an absolute credentials path. Avoid shell arguments, environment variables, logs and shell history for secret values. This version supports static signing keys only. Remount after rotating them.

Save a separate config at `$HOME/.config/dtfs-worker/config.json`. Both files must be regular files owned by the invoking user with mode 0600 or 0400. Keep them outside the mount. For example, adapt the following settings to your account.

```json
{
  "endpoint": "https://s3.example.org",
  "region": "us-east-1",
  "bucket": "my-workspace",
  "prefix": "work/user-one",
  "credentials_file": "/home/user/.config/dtfs-worker/credentials.json",
  "virtual_hosted": false,
  "timeout_secs": 30
}
```

Use the provider's S3 API endpoint and signing region. The default path style places the bucket in the URL path. Set `virtual_hosted` to true for bucket-prefixed hostnames. Use `ca_file` for an additional trusted PEM CA (absolute path, regular file, at most 1 MiB). TLS verification is enabled. Explicit `allow_http: true` permits cleartext HTTP only for isolated local fixtures on a loopback IP with path addressing. The endpoint cannot include credentials, queries or fragments. Set a nonempty prefix without leading, trailing or repeated slashes. Request deadlines range from 1 to 120 seconds.

## Initialize once and mount

```sh
cfg="$HOME/.config/dtfs-worker/config.json"
dtfs-worker init "$cfg"
dtfs-worker mount "$cfg" "$HOME/workspace"
```

In another terminal create a directory and files, change permissions, rename a file, then close all handles and leave the mount. Unmount with `fusermount3 -u "$HOME/workspace"`. After the worker exits run `dtfs-worker check "$cfg"` to read the latest manifest and verify the digest of every referenced chunk. To recover on a clean host, use the same numeric Unix identity, provision the two files, create an empty directory and repeat only the mount command. No local cache or initialization is needed. A repeated init must fail.

## Commit and recovery

The S3 service must implement atomic conditional PUT, strong ETags and read-after-write consistency. All three commands first write the expendable `worker-v1/cas-probe` key and require HTTP 412 on impossible If-Match and If-None-Match requests. A service that ignores these conditions cannot safely host this workspace.

Each mutation uploads SHA-256-addressed chunks first, then publishes a checksummed directory tree at `worker-v1/HEAD`. Initialization uses If-None-Match. Subsequent changes use If-Match with the last accepted ETag. A unique transaction ID lets a worker confirm an ambiguous response by reading back the exact desired manifest. A stale writer cannot replace a newer root. If a commit is uncertain or conflicts, stop writing, unmount, check the remote state and remount. A failed write can leave unreferenced objects. There is no automatic garbage collection.

Only one active writer is supported. Other mounts can retain stale views. Every successful FUSE write request has already completed the remote commit. A large application write can span several requests and a failed later request leaves earlier commits visible. Ordinary files and directories support sparse writes, truncate, rename and numeric owner, group and rwx permissions. Replacing or unlinking open files returns EBUSY. Symlinks, hard links, special files, ACLs, extended attributes and persistent access times are outside this version.

## Limits

The v1 worker holds the namespace in memory, copies it for a mutation and rewrites the manifest per commit. Limits are **8,192 nodes including the root, 32,768 chunk references across all files and an 8 MiB encoded manifest**. The first limit reached wins. A chunk is at most 1 MiB, giving at most 32 GiB of dense file data. Sparse holes require no chunks. Individual FUSE transfers are capped at 1 MiB. These limits apply to the entire workspace, including cold files. This implementation targets small single-user workspaces.
