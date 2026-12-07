# DTFS CLI mount contract

FUSE: `dtfs mount /mnt/dtfs --driver fuse --endpoint <HTTP_URL> --token-file <FILE>`
runs the FUSE client in the foreground.

Native: use the same command with `--driver kernel` and explicit
`--kernel-server <IPv4:port>`. `--server` is an alias for the HTTP `--endpoint`,
not the native protocol address. Both aliases together are rejected.
`--root` selects an existing remote directory resolved through authenticated HTTP
stat; its inode is passed as `root_ino` to the native driver.

The native kernel module must already be registered as `dtfs` in
`/proc/filesystems`. The CLI does not run modprobe/insmod and never automatically
falls back to FUSE. Administrators load modules only through the exclusive Spot
node guard. The mount target must be an existing absolute non-root real directory.
The token must come from an existing regular `--token-file` of 1..4096 bytes;
only trailing CR/LF are removed by the transport. Environment tokens are not
accepted for native mounts.

The CLI retains the open token descriptor in the same process that invokes
`libc::mount`. Options contain `addr`, `port`, `token_fd`, `root_ino`, `cache_bytes`
and `rpc_slots`; they contain no credential text. Native success returns zero
immediately after mount completes. `--read-only true` passes MS_RDONLY.

Native cache is 4KiB..1TiB (default 64MiB), request slots are 1..64 (default 8).
The kernel includes its fixed RPC buffer pool and managed cache allocations in
cache_bytes and rejects budgets too small for the selected slot count. Socket/VFS
framework allocations still require host/cgroup accounting during acceptance. Native
read/write limits use bit/s, share a per-mount budget across RPC slots, and pass
`read_bps`/`write_bps` to the module. Zero pauses that direction; omission is unlimited.
FUSE-only options cannot pretend to configure native functionality.

`dtfs unmount` verifies the exact filesystem type from mountinfo, uses umount2
for `dtfs` and fusermount3 for `fuse.dtfs`, and refuses foreign filesystems.
No lazy/forced unmount is enabled.

Unit assets cover parsing, endpoint rejection, exact type detection, fd-only mount
data and budget bounds. They have not been executed in this code-generation stage;
actual kernel mounting is reserved for the dedicated Spot acceptance lane.
