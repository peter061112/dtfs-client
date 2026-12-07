#!/usr/bin/env bash
# Bazel action: build one Rust binary using locked offline vendored inputs.
set -euo pipefail
if [[ $# -ne 7 ]]; then
  echo 'usage: cargo-build.sh CARGO RUSTC MANIFEST VENDOR PACKAGE BINARY OUTPUT' >&2
  exit 2
fi
dtfs_cargo=$(realpath "$1")
dtfs_rustc=$(realpath "$2")
dtfs_manifest=$(realpath "$3")
dtfs_vendor=$(realpath "$4")
dtfs_package=$5
dtfs_binary=$6
dtfs_output=$(realpath -m "$7")
[[ -f "$(dirname "$dtfs_manifest")/Cargo.lock" ]] || { echo 'Cargo.lock is required' >&2; exit 1; }
[[ -d "$dtfs_vendor" ]] || { echo 'Vendored crate directory is required; network fallback is disabled' >&2; exit 1; }
dtfs_tmp=$(mktemp -d "${TMPDIR:-/tmp}/dtfs-bazel.XXXXXXXX")
trap 'rm -rf -- "$dtfs_tmp"' EXIT
export CARGO_HOME="$dtfs_tmp/cargo-home"
export CARGO_TARGET_DIR="$dtfs_tmp/target"
export CARGO_NET_OFFLINE=true
export RUSTC="$dtfs_rustc"
export RUSTDOC="$(dirname "$dtfs_rustc")/rustdoc"
mkdir -p "$CARGO_HOME"
cd "$(dirname "$dtfs_manifest")"
"$dtfs_cargo" build --frozen --offline --release --jobs "${DTFS_CARGO_JOBS:-2}" \
  --config 'source.crates-io.replace-with="dtfs-vendored"' \
  --config "source.dtfs-vendored.directory=\"$dtfs_vendor\"" \
  --manifest-path "$dtfs_manifest" --package "$dtfs_package" --bin "$dtfs_binary"
mkdir -p "$(dirname "$dtfs_output")"
cp "$CARGO_TARGET_DIR/release/$dtfs_binary" "$dtfs_output"
chmod 0755 "$dtfs_output"
