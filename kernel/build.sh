#!/usr/bin/env bash
# Static client kernel module (dtfs.ko) compilation only.
# This script never loads modules or mounts any filesystem.
set -euo pipefail
dtfs_source=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dtfs_kdir=${DTFS_KDIR:-}
dtfs_out=${DTFS_KERNEL_OUTPUT_DIR:-}
while [[ $# -gt 0 ]]; do
  case "$1" in
    --kdir) dtfs_kdir=$2; shift 2;;
    --output) dtfs_out=$2; shift 2;;
    *) echo 'usage: build.sh [--kdir KERNEL_HEADERS] [--output NEW_OUTPUT_DIRECTORY]' >&2; exit 2;;
  esac
done

dtfs_module_vermagic() {
  local module=$1 value=''
  if command -v modinfo >/dev/null 2>&1; then
    value=$(modinfo -F vermagic "$module" 2>/dev/null || true)
  fi
  if [[ -z "$value" ]]; then
    value=$(tr '\0' '\n' < "$module" | grep -m1 '^vermagic=' | sed 's/^vermagic=//' || true)
  fi
  printf '%s' "$value"
}

if [[ -z "$dtfs_kdir" ]]; then
  if [[ -d "/lib/modules/$(uname -r)/build" ]]; then
    dtfs_kdir="/lib/modules/$(uname -r)/build"
  elif [[ -d "/usr/src/linux-headers-$(uname -r)" ]]; then
    dtfs_kdir="/usr/src/linux-headers-$(uname -r)"
  else
    echo "Linux 6.8+ kbuild headers not found; install linux-headers-$(uname -r) or pass --kdir" >&2
    exit 1
  fi
fi
dtfs_kdir=$(realpath "$dtfs_kdir")
[[ -f "$dtfs_kdir/Module.symvers" && -f "$dtfs_kdir/.config" && -f "$dtfs_kdir/Makefile" ]] || { echo 'complete kernel kbuild headers (Module.symvers, .config, Makefile) required' >&2; exit 1; }
dtfs_krel=$(basename "$dtfs_kdir")
if [[ "$dtfs_krel" == linux-headers-* ]]; then
  dtfs_krel=${dtfs_krel#linux-headers-}
else
  dtfs_krel=$(make -s -C "$dtfs_kdir" kernelrelease)
fi

if [[ -n "${DTFS_KERNEL_CC:-}" ]]; then
  dtfs_cc=$DTFS_KERNEL_CC
else
  dtfs_cc=$(command -v gcc-13 || command -v gcc || true)
fi
[[ -x "$dtfs_cc" ]] || { echo "GCC compiler not found for target $dtfs_krel" >&2; exit 1; }

dtfs_jobs=${DTFS_KERNEL_BUILD_JOBS:-2}
[[ "$dtfs_jobs" =~ ^[1-8]$ ]] || { echo 'compile concurrency must be 1..8' >&2; exit 2; }
if [[ -z "$dtfs_out" ]]; then
  mkdir -p "$HOME/.cache/dtfs-kernel-builds"
  dtfs_out=$(mktemp -d "$HOME/.cache/dtfs-kernel-builds/build.XXXXXXXX")
else
  [[ ! -e "$dtfs_out" ]] || { echo 'output directory exists; preserving previous build evidence' >&2; exit 1; }
  mkdir -p "$dtfs_out"
fi
dtfs_out=$(realpath "$dtfs_out")
[[ "$dtfs_out" != "$dtfs_source" && "$dtfs_out" != "$dtfs_source/"* ]] || { echo 'build outputs must be outside kernel source' >&2; exit 1; }
for file in dtfs.c dtfs.h dtf1_proto.h dtfs_cache_disk.h dtfs_local_transport.h Makefile Kbuild; do
  [[ ! -f "$dtfs_source/$file" ]] || cp "$dtfs_source/$file" "$dtfs_out/$file"
done
[[ -f "$dtfs_out/dtfs.c" && ( -f "$dtfs_out/Makefile" || -f "$dtfs_out/Kbuild" ) ]] || { echo 'kernel implementation sources are missing' >&2; exit 1; }
export KBUILD_BUILD_USER=dtfs KBUILD_BUILD_HOST=builder
if ! make -C "$dtfs_kdir" M="$dtfs_out" CC="$dtfs_cc" HOSTCC="$dtfs_cc" \
  KCFLAGS="-ffile-prefix-map=$dtfs_out=. -fmacro-prefix-map=$dtfs_out=." -j "$dtfs_jobs" W=1 modules > "$dtfs_out/build.log" 2>&1; then
  tail -35 "$dtfs_out/build.log" >&2
  printf 'static compilation failed; preserved log: %s\n' "$dtfs_out/build.log" >&2
  exit 1
fi
[[ -s "$dtfs_out/dtfs.ko" ]] || { echo 'kbuild did not produce dtfs.ko' >&2; exit 1; }
dtfs_vermagic=$(dtfs_module_vermagic "$dtfs_out/dtfs.ko")
if [[ -z "$dtfs_vermagic" ]]; then
  echo 'warning: modinfo unavailable and no vermagic in .modinfo; skipping the target-kernel vermagic check' >&2
  dtfs_vermagic='unknown'
fi
[[ "$dtfs_vermagic" == unknown || "$dtfs_vermagic" = "$dtfs_krel "* ]] || { echo "module vermagic does not match target kernel $dtfs_krel" >&2; exit 1; }

python3 - "$dtfs_out" "$dtfs_kdir" "$dtfs_cc" "$dtfs_vermagic" "$dtfs_krel" <<'PY'
import hashlib, json, platform, subprocess, sys, time
from pathlib import Path
out, kdir, cc, vermagic, krel = map(str, sys.argv[1:6])
def digest(path):
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()
record = {
    'created_unix': int(time.time()),
    'host': platform.node(),
    'host_kernel': platform.release(),
    'target_kernel': krel,
    'compiler': subprocess.check_output([cc, '--version'], text=True).splitlines()[0],
    'module_sha256': digest(Path(out) / 'dtfs.ko'),
    'module_size': (Path(out) / 'dtfs.ko').stat().st_size,
    'vermagic': vermagic,
    'module_symvers_sha256': digest(Path(kdir) / 'Module.symvers'),
    'source_files': {
        p.name: digest(p)
        for p in sorted(Path(out).glob('*'))
        if p.name in ('dtfs.c', 'dtfs.h', 'dtf1_proto.h', 'dtfs_cache_disk.h', 'dtfs_local_transport.h', 'Makefile', 'Kbuild')
    },
    'validation': 'static compilation only',
    'loaded': False,
    'mounted': False,
}
with (Path(out) / 'build-receipt.json').open('x') as stream:
    json.dump(record, stream, indent=2)
    stream.write('\n')
PY
printf '%s\n' "$dtfs_out/dtfs.ko"
