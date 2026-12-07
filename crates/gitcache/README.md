# dtfs-gitcache

DTFS git-aware cache (P2), client-side only. The user path is **plain `git`**:
a node-level `url.<mirror>/<group>/.insteadOf` mapping redirects upstream
repository URLs to local bare mirrors on the node's own disk, and
same-filesystem clones hardlink objects (zero copy, milliseconds). The DTFS
server is fully transparent to git data; nothing here calls a DTFS RPC.

- `dtfs-gitcached` — client-node lazy warm executor. Keeps
  `<cache_root>/<group>/<repo>.git` (a symlink into `epochs/<repo>-e<ts>.git`),
  refreshes hot branches on an interval, serves `status`/`touch`/`warm` over a
  unix socket, writes Prometheus textfile metrics, rotates deterministic
  repacks between retained epochs, writes pack pins (`pack.threads=1`,
  window/depth, `fetch.unpackLimit=1`) and re-verifies them after every fetch
  and inside every rotated epoch **before** it is published.
  Subcommands:
  - `run` (daemon), `check`, `repack [--index-only]`,
  - `sync [--repo NAME]` — one-shot lifecycle step: the daemon's load path
    creates/validates the epoch mirrors, pins and DAC, then each selected repo
    is fetched exactly once (single-flight) and the snapshot persisted; exits
    non-zero on any fetch failure (installers fail closed),
  - `prune [--repo NAME] [--stale] [--retain-days N] [--dry-run]` —
    reclamation: expired epochs per `retain_epoch_days` (the live epoch is
    never removed), and with `--stale` the mirrors/epochs of repositories the
    config no longer lists (only layout-verified links/epochs are touched),
  - `install [--mirror-root PATH] [--url-prefix URL]... [--scope
    system|global|file] [--gitconfig PATH] [--conf PATH] [--dry-run]
    [--uninstall]` — renders the `url.<mirror>.insteadOf` include file and
    registers it through native `git config` (`--system`, `--global` for a
    per-user mirror, or `--file`); also writes the exact `safe.directory`
    entries. One Rust implementation, unit-tested in `src/install.rs`;
  - `selftest --repo R` — interception contract: pack pins read back, two
    `file://` clones of a frozen copy produce byte-identical packs, a
    plain-path clone shares object inodes with the mirror (workdir must be on
    the mirror's filesystem);
  - `auth-sync [--repo R] [--dry-run]` — syncs GitLab project members
    (read-only PRIVATE-TOKEN) into the repo's local unix group; removal only
    touches members it added itself.

### Stale upstreams and cached identity (B14-C2)

The mirror is an **append-only cache**. A fetch never writes the live refs
directly: it lands in the private `refs/dtfs/incoming/*` namespace (with
`--refmap=`/`--no-tags`, so git cannot also write `refs/remotes/origin/*` or
auto-follow tags past the policy) and every ref is then applied by one atomic,
CAS-checked `git update-ref` transaction: branches may only be created or
fast-forwarded, tags/custom destinations are never rewritten in place. A stale
or rolled-back upstream (same URL, older tip) therefore cannot rewind a cached
branch: the fetch succeeds, the attempt is reported in `held_back` (status
JSON, `refs_held_back` log event, `dtfs_gitcached_repo_held_back_refs`
metric), and clones keep the cached identity. When the upstream history moves
forward again from the cached tip, the mirror converges on its own. A network
failure still fails the fetch before any ref is touched. Every published ref
object is re-verified through one batched `cat-file --batch-check` (no
refs-without-objects).

Persisted snapshots are re-verified at daemon start: a snapshot is served
only when it still names the configured upstream URL and every advertised ref
is exactly what the mirror carries; anything else is dropped
(`snapshot_provenance_dropped` event) instead of advertising an identity the
mirror cannot back. `dtfs-git clone` additionally records `head_sha` and
`identity_verified` in `.git/dtfs-clone.json` and fails closed if the clone
HEAD neither equals nor descends from the advertised snapshot. Cold misses
(unknown repo, branch absent from the snapshot, upstream down for a branch
never fetched) always exit non-zero; nothing falls back upstream.

DAC application is scoped: a full `chgrp/chmod` walk runs once per mirror
epoch (stamped in `<state_dir>/repos/<repo>.dac.json`); refreshes only touch
the growing surface (root entries, `refs/`, `objects/pack`, `objects/info`)
so a 15 s refresh never becomes an O(objects) metadata storm.
- `dtfs-git` — **internal experiment only** (status/warm probes for operators
  and acceptance); not a user path.

Node pieces (see `prd/git-cache-service.md`):

- `scripts/install-gitconfig.sh` — thin wrapper around
  `dtfs-gitcached install --scope system`: writes
  `/etc/gitconfig.d/dtfs-git-cache.conf` (include file) with the group-prefix
  `insteadOf` mappings (repeatable `--url-prefix`) plus native performance
  switches, and **exact** `safe.directory` entries for every existing mirror
  link directly into `/etc/gitconfig` — git's protected config ignores
  includes and this git matches exact paths only, so **re-run the installer
  after adding a mirror**. The default mirror root is the client-local disk
  (`/data/gitcache/mirrors`). `dtfs-gitcached install --scope global` is the
  per-user variant (`git config --global`, `~/.config/git/` include file).
  Fail-closed: an unmirrored repository errors; no upstream fallback.
- `scripts/dtfs-gitcached-authsync.{service,timer}` — 180s member sync so
  revocation lands within one period.
- Mirror DAC: directories 2750, files 0660, owned by the per-repo group
  (`gitcache-<repo>`); unauthorized users get EACCES from the first second.
  Group-writable files keep the hardlink fast path under
  `fs.protected_hardlinks=1`; the write risk is bounded by the single-writer
  daemon and project-member-only group membership. root can always read them
  (documented inherent boundary).

Read-only upstream credentials live in a file named by the daemon config
(`credential_file`); the daemon answers git's askpass prompts from that file in
a helper mode of its own process (hardlinked into the state dir so in-place
binary upgrades stay safe). The token never enters argv, remote URLs, logs or
the repository; `auth-sync` sends it as a PRIVATE-TOKEN header. The node-level
git config sets an empty `credential.helper`: https pushes do not prompt for
credentials (use an SSH remote; ssh URLs are not rewritten).

Local end-to-end fixture (no network): `tests/e2e_local.sh` after
`cargo build -p dtfs-gitcache`. Node acceptance: `tests/acceptance_bare_git.sh`
(bare git only). Full design and evidence: `prd/git-cache-service.md` and
`reports/dtfs-git-cache-p2-20261116/`.
