#!/usr/bin/env bash
# Bazel action adapter for the DTFS Linux kernel client module (dtfs.ko).
set -euo pipefail
[[ $# -eq 6 ]] || { echo 'kernel-build.sh BUILDER KDIR CC MODULE RECEIPT LOG' >&2; exit 2; }
dtfs_builder=$(realpath "$1")
dtfs_kdir_in=$2
dtfs_cc_in=$3
dtfs_module=$(realpath -m "$4")
dtfs_receipt=$(realpath -m "$5")
dtfs_log=$(realpath -m "$6")

if [[ -n "$dtfs_kdir_in" ]]; then
  dtfs_kdir=$(realpath "$dtfs_kdir_in")
elif [[ -d "/lib/modules/$(uname -r)/build" ]]; then
  dtfs_kdir=$(realpath "/lib/modules/$(uname -r)/build")
elif [[ -d "/usr/src/linux-headers-$(uname -r)" ]]; then
  dtfs_kdir=$(realpath "/usr/src/linux-headers-$(uname -r)")
else
  echo "kbuild tree missing: install linux-headers-$(uname -r) or set kdir" >&2
  exit 1
fi
[[ -d "$dtfs_kdir" ]] || { echo "kbuild tree missing: $dtfs_kdir" >&2; exit 1; }

if [[ -n "$dtfs_cc_in" ]]; then
  export DTFS_KERNEL_CC
  DTFS_KERNEL_CC=$(realpath "$dtfs_cc_in")
fi

dtfs_tmp=$(mktemp -d "${TMPDIR:-/tmp}/dtfs-kbuild.XXXXXXXX")
trap 'rm -rf -- "$dtfs_tmp"' EXIT
if ! "$dtfs_builder" --kdir "$dtfs_kdir" --output "$dtfs_tmp/build" > "$dtfs_tmp/result" 2> "$dtfs_tmp/diagnostic"; then
  cat "$dtfs_tmp/diagnostic" >&2
  [[ ! -f "$dtfs_tmp/build/build.log" ]] || cp "$dtfs_tmp/build/build.log" "$dtfs_log"
  exit 1
fi
mkdir -p "$(dirname "$dtfs_module")"
cp "$dtfs_tmp/build/dtfs.ko" "$dtfs_module"
cp "$dtfs_tmp/build/build-receipt.json" "$dtfs_receipt"
cp "$dtfs_tmp/build/build.log" "$dtfs_log"
