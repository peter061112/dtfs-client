#!/usr/bin/env bash
# Bazel action: compile one Rust unit/integration test binary offline.
set -euo pipefail
if [[ $# -ne 8 ]]; then
  echo 'usage: cargo-test.sh CARGO RUSTC MANIFEST VENDOR PACKAGE KIND TARGET_NAME OUTPUT' >&2
  exit 2
fi
dtfs_cargo=$(realpath "$1")
dtfs_rustc=$(realpath "$2")
dtfs_manifest=$(realpath "$3")
dtfs_vendor=$(realpath "$4")
dtfs_package=$5
dtfs_kind=$6
dtfs_target=$7
dtfs_output=$(realpath -m "$8")
[[ -f "$(dirname "$dtfs_manifest")/Cargo.lock" ]] || { echo 'Cargo.lock is required' >&2; exit 1; }
[[ -d "$dtfs_vendor" ]] || { echo 'Vendored crate directory is required; network fallback is disabled' >&2; exit 1; }
dtfs_tmp=$(mktemp -d "${TMPDIR:-/tmp}/dtfs-bazel-test.XXXXXXXX")
trap 'rm -rf -- "$dtfs_tmp"' EXIT
export CARGO_HOME="$dtfs_tmp/cargo-home"
export CARGO_TARGET_DIR="$dtfs_tmp/target"
export CARGO_NET_OFFLINE=true
export RUSTC="$dtfs_rustc"
export RUSTDOC="$(dirname "$dtfs_rustc")/rustdoc"
mkdir -p "$CARGO_HOME"
cd "$(dirname "$dtfs_manifest")"

extra_args=()
case "$dtfs_kind" in
  lib) extra_args=(--lib) ;;
  bin)
    [[ -n "$dtfs_target" ]] || { echo 'bin test requires target_name' >&2; exit 2; }
    extra_args=(--bin "$dtfs_target")
    ;;
  test)
    [[ -n "$dtfs_target" ]] || { echo 'integration test requires target_name' >&2; exit 2; }
    extra_args=(--test "$dtfs_target")
    ;;
  *) echo "unsupported test target kind: $dtfs_kind" >&2; exit 2 ;;
esac

dtfs_messages="$dtfs_tmp/cargo-messages.jsonl"
"$dtfs_cargo" test --frozen --offline --no-run --jobs "${DTFS_CARGO_JOBS:-2}" \
  --message-format=json \
  --config 'source.crates-io.replace-with="dtfs-vendored"' \
  --config "source.dtfs-vendored.directory=\"$dtfs_vendor\"" \
  --manifest-path "$dtfs_manifest" --package "$dtfs_package" "${extra_args[@]}" \
  > "$dtfs_messages"

dtfs_built=$(python3 - "$dtfs_messages" <<'PY'
import json, sys
found = []
with open(sys.argv[1], "r", encoding="utf-8") as fh:
    for line in fh:
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if msg.get("reason") == "compiler-artifact" and msg.get("profile", {}).get("test") and msg.get("executable"):
            found.append(msg["executable"])
if len(found) != 1:
    raise SystemExit(f"expected 1 compiled test executable, got {len(found)}: {found}")
print(found[0])
PY
)

mkdir -p "$(dirname "$dtfs_output")"
cp "$dtfs_built" "$dtfs_output"
chmod 0755 "$dtfs_output"
