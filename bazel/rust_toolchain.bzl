"""Hermetic pinned Rust toolchain repository rule for DTFS Bazel builds.

Downloads the official Rust 1.95.0 release tarballs from static.rust-lang.org
and verifies their SHA-256 digests before installing into the Bazel external
repository `@dtfs_rust`.

Internal or air-gapped mirrors can redirect `static.rust-lang.org` via Bazel's
`--downloader_config` rewrite rules without modifying this file.
"""

_RUST_VERSION = "1.95.0"
_RUST_DIST_DATE = "2026-04-16"

_COMPONENTS = {
    "x86_64-unknown-linux-gnu": [
        (
            "rustc",
            "8426a3d170a5879f5682f5fbdd024a1779b3951e7baba685af2d6dc32a6dfc15",
        ),
        (
            "rust-std",
            "047ea7098803d3500fa1072e9cee5392697e21525559e4458128a2bf874aa382",
        ),
        (
            "cargo",
            "e74edd2cf7d0f1f1383b4f00eb90c843750bc489e2ccf7214e6476678a907425",
        ),
        (
            "rustfmt",
            "f1b2a7301513ffdd95ebf22ebbdd932e4d17fc806f748d93924740d0297b1396",
        ),
    ],
}

def _host_triple(ctx):
    os_name = ctx.os.name.lower()
    arch = ctx.os.arch.lower()
    if "linux" in os_name and arch in ("amd64", "x86_64"):
        return "x86_64-unknown-linux-gnu"
    fail("Unsupported host platform for pinned DTFS Rust toolchain: os=%s arch=%s" % (os_name, arch))

def _dtfs_rust_toolchain_impl(ctx):
    triple = _host_triple(ctx)
    components = _COMPONENTS[triple]
    pending = []
    for comp, sha256 in components:
        name = "%s-%s-%s" % (comp, _RUST_VERSION, triple)
        archive = "_downloads/%s.tar.xz" % name
        url = "https://static.rust-lang.org/dist/%s/%s.tar.xz" % (_RUST_DIST_DATE, name)
        tok = ctx.download(
            url = url,
            output = archive,
            sha256 = sha256,
            block = False,
        )
        pending.append((name, archive, tok))

    prefix = str(ctx.path("."))
    for name, archive, tok in pending:
        tok.wait()
        extract_dir = "_extract/%s" % name
        ctx.extract(
            archive = archive,
            output = extract_dir,
        )
        installer = ctx.path("%s/%s/install.sh" % (extract_dir, name))
        res = ctx.execute([
            "bash",
            str(installer),
            "--prefix=" + prefix,
            "--disable-ldconfig",
        ])
        if res.return_code != 0:
            fail("Failed to install Rust component %s:\n%s\n%s" % (name, res.stdout, res.stderr))

    ctx.delete("_downloads")
    ctx.delete("_extract")

    ctx.file(
        "BUILD.bazel",
        """exports_files(
    ["bin/cargo", "bin/rustc"],
    visibility = ["//visibility:public"],
)

filegroup(
    name = "toolchain",
    srcs = glob(["bin/**", "lib/**"]),
    visibility = ["//visibility:public"],
)
""",
        executable = False,
    )

dtfs_rust_toolchain = repository_rule(
    implementation = _dtfs_rust_toolchain_impl,
    doc = "Downloads and installs the pinned Rust toolchain for DTFS builds.",
)

def _rust_toolchain_ext_impl(_module_ctx):
    dtfs_rust_toolchain(name = "dtfs_rust")

rust_toolchain = module_extension(
    implementation = _rust_toolchain_ext_impl,
)
