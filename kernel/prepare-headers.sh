#!/usr/bin/env bash
# Immutable Ubuntu 5.15.0-181 headers + matching GCC 11, from configurable Ubuntu APT mirror.
set -euo pipefail
dtfs_cache=${DTFS_KERNEL_CACHE_ROOT:-"$HOME/.cache/dtfs-kernel/5.15.0-181-generic"}
dtfs_mirror=${DTFS_APT_MIRROR:-http://archive.ubuntu.com/ubuntu}
mkdir -p "$dtfs_cache/downloads" "$dtfs_cache/headers" "$dtfs_cache/compiler"
dtfs_names=(
  linux-headers-5.15.0-181_5.15.0-181.191_all.deb
  linux-headers-5.15.0-181-generic_5.15.0-181.191_amd64.deb
  cpp-11_11.4.0-1ubuntu1~22.04.3_amd64.deb
  gcc-11_11.4.0-1ubuntu1~22.04.3_amd64.deb
  gcc-11-base_11.4.0-1ubuntu1~22.04.3_amd64.deb
  libgcc-11-dev_11.4.0-1ubuntu1~22.04.3_amd64.deb
)
dtfs_hashes=(
  e79663e48ff1fd96dd9f1ba200d12ace01a0ec4b201068af3294ba3e160fa2ae
  f7b23c5b3b256442fa880a3e402826c87ed9eac4777664ca12c325ff9d4dec5d
  5243177370b810cc40341801a3b8def6cdd7477ac765862f7727a868629947a3
  5422307110e695d62a2574c8b765bf38d48b2ed520206e5b7d2b9081a68008f3
  a0445a3889fd4441cc3b3a125d6d1589de3d2628ca4e92a352170ed0fea4d18b
  35ed68622daf796ac010f63c73abd8aff851fc6d862038461b053b55dbec93a6
)
for i in "${!dtfs_names[@]}"; do
  name=${dtfs_names[$i]}
  target="$dtfs_cache/downloads/$name"
  case "$name" in linux-*) pool=pool/main/l/linux; dest="$dtfs_cache/headers";; *) pool=pool/main/g/gcc-11; dest="$dtfs_cache/compiler";; esac
  if [[ ! -f "$target" ]]; then
    curl --fail --show-error --silent --proto '=https' --max-time 180 \
      "$dtfs_mirror/$pool/$name" -o "$target.partial"
    mv "$target.partial" "$target"
  fi
  printf '%s  %s\n' "${dtfs_hashes[$i]}" "$target" | sha256sum --check --status
  dpkg-deb --extract "$target" "$dest"
done
dtfs_kdir="$dtfs_cache/headers/usr/src/linux-headers-5.15.0-181-generic"
printf '%s  %s\n' 93333e94d4fa356fd3df6e3d1a7eb01dafecc7cbd5e9a1eb1568842617c51cc2 "$dtfs_kdir/Module.symvers" | sha256sum --check --status
printf '%s  %s\n' df2dafef4d03a347b5b412b3c68fd97b16a672c9d40b28ab5ebb188e0c5bb490 "$dtfs_kdir/.config" | sha256sum --check --status
[[ -f "$dtfs_kdir/Makefile" && -x "$dtfs_kdir/scripts/mod/modpost" ]] || { echo 'incomplete kbuild headers' >&2; exit 1; }
[[ "$("$dtfs_cache/compiler/usr/bin/x86_64-linux-gnu-gcc-11" -dumpfullversion)" = 11.4.0 ]] || { echo 'matching GCC 11.4.0 unavailable' >&2; exit 1; }
# Only an absolute KDIR is printed; callers can capture it without parsing logs.
realpath "$dtfs_kdir"
