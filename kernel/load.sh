#!/usr/bin/env bash
# Operator-only kernel lifecycle entrypoint; live Spot proof is mandatory.
set -euo pipefail
dtfs_here=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
dtfs_node=''
dtfs_module=''
dtfs_sha=''
dtfs_operation=load
while [[ $# -gt 0 ]]; do
  case "$1" in
    --node-name) dtfs_node=$2; shift 2;;
    --module) dtfs_module=$2; shift 2;;
    --sha256) dtfs_sha=$2; shift 2;;
    --unload) dtfs_operation=unload; shift;;
    *) echo 'usage: load.sh --node-name NODE --module MODULE --sha256 EXPECTED [--unload]' >&2; exit 2;;
  esac
done
[[ $EUID -eq 0 && -n "$dtfs_node" ]] || { echo 'root and explicit node name are required' >&2; exit 1; }
# AK/SK must already be loaded from the frozen authorized source by the operator.
# preflight prints no credentials and has no JSON-file or label-only bypass.
if [[ "$dtfs_operation" = load ]]; then
  [[ -f "$dtfs_module" && "$dtfs_sha" =~ ^[a-f0-9]{64}$ ]] || { echo 'explicit module and SHA256 are required' >&2; exit 1; }
  printf '%s  %s\n' "$dtfs_sha" "$dtfs_module" | sha256sum --check --status
  [[ "$(/usr/sbin/modinfo -F name "$dtfs_module")" = dtfs ]] || { echo 'unexpected module name' >&2; exit 1; }
  "$dtfs_here/preflight.py" --node-name "$dtfs_node" --operation load --module "$dtfs_module"
  [[ ! -d /sys/module/dtfs ]] || { echo 'DTFS module already loaded; no overwrite or forced reload' >&2; exit 1; }
  /usr/sbin/insmod "$dtfs_module"
  [[ -d /sys/module/dtfs ]] || { echo 'module did not appear in sysfs' >&2; exit 1; }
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
