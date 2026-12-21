#!/usr/bin/env bash
# Operator-only kernel lifecycle entrypoint; live Spot proof is mandatory.
set -euo pipefail
dtfs_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dtfs_node=''
dtfs_module=''
dtfs_sha=''
dtfs_operation=load
dtfs_disk=''
dtfs_disk_bytes=''
dtfs_disk_floor=''
dtfs_params=()
while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-name) dtfs_node=$2; shift 2;;
    --module) dtfs_module=$2; shift 2;;
    --sha256) dtfs_sha=$2; shift 2;;
    --cache-disk) dtfs_disk=$2; shift 2;;
    --cache-disk-bytes) dtfs_disk_bytes=$2; shift 2;;
    --cache-disk-min-free-bytes) dtfs_disk_floor=${2:?minimum free bytes required}; shift 2;;
    --unload) dtfs_operation=unload; shift;;
    *) echo 'usage: load.sh --node-name NODE --module MODULE --sha256 EXPECTED [--cache-disk PATH --cache-disk-bytes N [--cache-disk-min-free-bytes N]] [--unload]' >&2; exit 2;;
  esac
done
[[ $EUID -eq 0 && -n "$dtfs_node" ]] || { echo 'root and explicit node name are required' >&2; exit 1; }
if [[ -n "$dtfs_disk" || -n "$dtfs_disk_bytes" || -n "$dtfs_disk_floor" ]]; then
  [[ "$dtfs_operation" = load ]] || { echo 'cache settings are load-only' >&2; exit 2; }
  # A path is an explicit opt-in. Never fall back to the root volume if a
  # dedicated cache disk is missing and never expose a writable shared path.
  dtfs_disk_floor=${dtfs_disk_floor:-1073741824}
  python3 - "$dtfs_disk" "$dtfs_disk_bytes" "$dtfs_disk_floor" <<'PY'
import os,re,stat,sys
from pathlib import Path
name,limit,floor=sys.argv[1:]
p=Path(name)
if not re.fullmatch(r'/[A-Za-z0-9_./-]+',name) or str(p.resolve(strict=True))!=name:
    raise SystemExit('cache path must be a canonical absolute directory')
s=p.stat()
if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or stat.S_IMODE(s.st_mode)!=0o700:
    raise SystemExit('cache directory must be root-owned with mode 0700')
if s.st_dev==Path('/').stat().st_dev:
    raise SystemExit('cache must be on a separate volume')
if not all(re.fullmatch(r'[1-9][0-9]{0,19}',v) for v in (limit,floor)) or not (1<<30)<=int(floor)<int(limit)<(1<<64):
    raise SystemExit('require 1 GiB <= minimum free bytes < cache bytes < 2^64')
PY
  dtfs_params+=(cache_disk_enable=1 "cache_disk_path=$dtfs_disk" "cache_disk_bytes=$dtfs_disk_bytes"
                "cache_disk_min_free_bytes=$dtfs_disk_floor" cache_disk_dirty_enable=1)
fi
# AK/SK must already be loaded from the frozen authorized source by the operator.
# preflight prints no credentials and has no JSON-file or label-only bypass.
if [[ "$dtfs_operation" = load ]]; then
  [[ -f "$dtfs_module" && "$dtfs_sha" =~ ^[a-f0-9]{64}$ ]] || { echo 'explicit module and SHA256 are required' >&2; exit 1; }
  printf '%s  %s\n' "$dtfs_sha" "$dtfs_module" | sha256sum --check --status
  [[ "$(/usr/sbin/modinfo -F name "$dtfs_module")" = dtfs ]] || { echo 'unexpected module name' >&2; exit 1; }
  "$dtfs_here/preflight.py" --node-name "$dtfs_node" --operation load --module "$dtfs_module"
  [[ ! -d /sys/module/dtfs ]] || { echo 'DTFS module already loaded; no overwrite or forced reload' >&2; exit 1; }
  /usr/sbin/insmod "$dtfs_module" "${dtfs_params[@]}"
  [[ -d /sys/module/dtfs ]] || { echo 'module did not appear in sysfs' >&2; exit 1; }
  if ((${#dtfs_params[@]})); then
    [[ $(< /sys/module/dtfs/parameters/cache_disk_enable) = Y &&
       $(< /sys/module/dtfs/parameters/cache_disk_dirty_enable) = Y &&
       $(< /sys/module/dtfs/parameters/cache_disk_path) = "$dtfs_disk" &&
       $(< /sys/module/dtfs/parameters/cache_disk_min_free_bytes) = "$dtfs_disk_floor" &&
       $(< /sys/module/dtfs/parameters/cache_disk_bytes) = "$dtfs_disk_bytes" ]] ||
       { echo 'loaded module has unexpected disk cache settings' >&2; exit 1; }
  fi
else
  "$dtfs_here/preflight.py" --node-name "$dtfs_node" --operation unload
  [[ -d /sys/module/dtfs ]] || exit 0
  [[ "$(cat /sys/module/dtfs/refcnt)" = 0 ]] || { echo 'module is still referenced; refusing unload' >&2; exit 1; }
  python3 - <<'PY'
from pathlib import Path
for line in Path('/proc/self/mountinfo').read_text().splitlines():
 fields=line.split()
 if '-' in fields and fields[fields.index('-')+1]=='dtfs':raise SystemExit('DTFS mount still present; refusing unload')
PY
  /usr/sbin/rmmod dtfs
  [[ ! -d /sys/module/dtfs ]] || { echo 'module remains loaded' >&2; exit 1; }
fi
