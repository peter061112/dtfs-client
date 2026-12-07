"""Pure-Starlark Cargo.lock vendor repository rule for offline Bazel builds.

Parses `Cargo.lock`, fetches each locked crates.io tarball via Bazel's
downloader with SHA-256 verification (compatible with `--downloader_config`
mirror rewrites), extracts it into a Cargo directory-source layout, and exposes
all vendored crate sources via `@dtfs_vendor//:sources`.
"""

_CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
_DOWNLOAD_BATCH_SIZE = 32

def _parse_cargo_lock(text):
    packages = []
    cur = None
    for raw in text.splitlines():
        line = raw.strip()
        if line == "[[package]]":
            if cur != None:
                packages.append(cur)
            cur = {}
            continue
        if cur == None or not line or line.startswith("#"):
            continue
        if line.startswith("["):
            packages.append(cur)
            cur = None
            continue
        if "=" in line:
            key, val = line.split("=", 1)
            key = key.strip()
            val = val.strip()
            if key in ("name", "version", "source", "checksum") and len(val) >= 2 and val.startswith("\"") and val.endswith("\""):
                cur[key] = val[1:-1]
    if cur != None:
        packages.append(cur)
    return [
        p
        for p in packages
        if p.get("source") == _CRATES_IO_SOURCE and p.get("checksum")
    ]

def _dtfs_cargo_vendor_impl(ctx):
    lock_content = ctx.read(ctx.attr.lockfile)
    packages = _parse_cargo_lock(lock_content)
    if not packages:
        fail("No crates.io packages found in %s" % ctx.attr.lockfile)

    for start in range(0, len(packages), _DOWNLOAD_BATCH_SIZE):
        batch = packages[start:start + _DOWNLOAD_BATCH_SIZE]
        pending = []
        for pkg in batch:
            name = pkg["name"]
            version = pkg["version"]
            checksum = pkg["checksum"]
            dir_name = "%s-%s" % (name, version)
            archive = "_archives/%s.tar.gz" % dir_name
            url = "https://crates.io/api/v1/crates/%s/%s/download" % (name, version)
            tok = ctx.download(
                url = url,
                output = archive,
                sha256 = checksum,
                block = False,
            )
            pending.append((dir_name, archive, checksum, tok))

        for dir_name, archive, checksum, tok in pending:
            tok.wait()
            ctx.extract(
                archive = archive,
                output = dir_name,
                stripPrefix = dir_name,
            )
            ctx.file(
                "%s/.cargo-checksum.json" % dir_name,
                "{\"files\":{},\"package\":\"%s\"}\n" % checksum,
                executable = False,
            )
            ctx.delete(archive)

    ctx.delete("_archives")

    ctx.file(
        "BUILD.bazel",
        """filegroup(
    name = "sources",
    srcs = glob(["**"], exclude = ["BUILD.bazel", "WORKSPACE", "WORKSPACE.bazel"]),
    visibility = ["//visibility:public"],
)
""",
        executable = False,
    )

dtfs_cargo_vendor = repository_rule(
    implementation = _dtfs_cargo_vendor_impl,
    attrs = {
        "lockfile": attr.label(
            allow_single_file = True,
            mandatory = True,
            doc = "Workspace Cargo.lock used to resolve locked crate versions and SHA-256 digests.",
        ),
    },
    doc = "Fetches and unpacks all locked crates.io dependencies from Cargo.lock.",
)

def _cargo_vendor_ext_impl(_module_ctx):
    dtfs_cargo_vendor(
        name = "dtfs_vendor",
        lockfile = Label("//:Cargo.lock"),
    )

cargo_vendor = module_extension(
    implementation = _cargo_vendor_ext_impl,
)
