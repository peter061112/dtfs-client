# Bazel Build Rules for dtfs-client

`dtfs-client` uses pure Starlark Bazel module extensions (Bazel 9.3.2+) with
zero external BCR dependencies so client builds are reproducible and
self-contained.

## Repository Extensions (`MODULE.bazel`)

- **`//bazel:rust_toolchain.bzl` (`@dtfs_rust`)**: Downloads the pinned Rust
  `1.95.0` release components (`rustc`, `rust-std`, `cargo`, `rustfmt`) from
  `https://static.rust-lang.org/dist/2026-04-16/`, verifies every tarball's
  SHA-256 digest, and installs them into the external repository.
- **`//bazel:cargo_vendor.bzl` (`@dtfs_vendor`)**: Parses `Cargo.lock`,
  downloads every locked crate from `https://crates.io/api/v1/crates/...`
  with SHA-256 verification, and unpacks it into a Cargo directory-source tree.

## Build and Test Rules

- **`cargo.bzl`**: `cargo_binary` and `cargo_test` execute `cargo --frozen --offline`
  against `@dtfs_rust` and `@dtfs_vendor` with a fresh sandboxed `CARGO_HOME`.
- **`kernel.bzl`**: Statically compiles `dtfs.ko` (Linux 6.8+ client VFS/TCP &
  local-transport kernel module) against the host kbuild headers
  (`/lib/modules/$(uname -r)/build` by default) and emits a SHA-256 build
  receipt. Never loads a kernel module.

## Mirror / Air-Gapped Builds (`--downloader_config`)

All external downloads go through Bazel's downloader, so mirror or air-gapped
environments can rewrite upstream URLs locally without modifying tracked files:

```text
# Example local downloader.cfg (do not commit internal mirror URLs)
rewrite static.rust-lang.org/(.*) https://mirror.example.com/rust-static/$1
rewrite crates.io/(.*) https://mirror.example.com/cargo/$1
allow mirror.example.com
block *
```

Pass it via `--downloader_config=/path/to/downloader.cfg` or place local flags
in a gitignored `.bazelrc.local` file.
