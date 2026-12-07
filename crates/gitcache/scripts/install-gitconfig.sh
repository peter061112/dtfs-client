#!/usr/bin/env bash
# Node-level git interception for the DTFS git cache.
#
# Thin wrapper: the single implementation lives in `dtfs-gitcached install`
# (crates/gitcache/src/install.rs, unit-tested). It writes an include file
# that redirects upstream URLs to the client-local bare mirrors (plain paths:
# same-filesystem clones hardlink objects when the node permits it, copy
# otherwise) plus the native performance switches, and registers exact
# `safe.directory` entries for the existing mirror links. Idempotent;
# --uninstall removes the file and its registration.
#
# The default scope is `system` (node-level, /etc/gitconfig). Use
#   dtfs-gitcached install --scope global ...
# directly for a per-user mirror (~/.gitconfig via `git config --global`).
#
# usage: install-gitconfig.sh [--mirror-root PATH] [--url-prefix URL]...
#                             [--conf PATH] [--gitconfig PATH]
#                             [--scope system|global|file]
#                             [--dry-run] [--uninstall]
#
# The binary is located in this order: $DTFS_GITCACHED_BIN, ./dtfs-gitcached
# next to this script, <script dir>/bin/dtfs-gitcached, then PATH.
set -euo pipefail

script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

find_binary() {
  local candidate
  for candidate in \
    "${DTFS_GITCACHED_BIN:-}" \
    "$script_dir/dtfs-gitcached" \
    "$script_dir/bin/dtfs-gitcached" \
    "$(command -v dtfs-gitcached 2>/dev/null || true)"; do
    if [[ -n $candidate && -x $candidate ]]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

if ! binary=$(find_binary); then
  printf 'install-gitconfig.sh: dtfs-gitcached not found (set DTFS_GITCACHED_BIN)\n' >&2
  exit 2
fi

exec "$binary" install --scope system "$@"
