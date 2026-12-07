"""Offline Cargo binary and unit-test rules with explicit pinned toolchain/vendor inputs.

These rules never touch the network during build or test actions. All crate
dependencies and the Rust toolchain are declared explicitly via `@dtfs_vendor`
and `@dtfs_rust` and invoked with `cargo --frozen --offline`.
"""

def _vendor_root(ctx):
    if not ctx.files.vendor:
        fail("vendor inputs are empty; @dtfs_vendor must supply locked crate sources")
    vendor_root = ctx.files.vendor[0].owner.workspace_root
    if not vendor_root:
        fail("vendor inputs must come from the declared external vendor repository")
    for source in ctx.files.vendor:
        if source.owner.workspace_root != vendor_root:
            fail("all vendor inputs must belong to the same repository")
    return vendor_root

def _cargo_binary_impl(ctx):
    output = ctx.actions.declare_file(ctx.label.name)
    args = ctx.actions.args()
    args.add(ctx.executable.cargo.path)
    args.add(ctx.executable.rustc.path)
    args.add(ctx.file.manifest.path)
    args.add(_vendor_root(ctx))
    args.add(ctx.attr.package)
    args.add(ctx.attr.binary)
    args.add(output.path)
    ctx.actions.run(
        executable = ctx.executable._builder,
        arguments = [args],
        inputs = depset(ctx.files.srcs + ctx.files.vendor + [ctx.file.manifest]),
        tools = depset(ctx.files.toolchain + [ctx.executable.cargo, ctx.executable.rustc]),
        outputs = [output],
        mnemonic = "DtfsCargoOffline",
        progress_message = "Building DTFS binary %s (%s) from locked offline inputs" % (ctx.attr.binary, ctx.attr.package),
        use_default_shell_env = False,
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
    )
    return [DefaultInfo(files = depset([output]), executable = output)]

cargo_binary = rule(
    implementation = _cargo_binary_impl,
    executable = True,
    attrs = {
        "srcs": attr.label_list(allow_files = True, mandatory = True),
        "vendor": attr.label_list(allow_files = True, mandatory = True),
        "manifest": attr.label(allow_single_file = True, mandatory = True),
        "package": attr.string(mandatory = True),
        "binary": attr.string(mandatory = True),
        "cargo": attr.label(executable = True, allow_single_file = True, cfg = "exec", mandatory = True),
        "rustc": attr.label(executable = True, allow_single_file = True, cfg = "exec", mandatory = True),
        "toolchain": attr.label_list(allow_files = True, mandatory = True),
        "_builder": attr.label(default = Label("//bazel:cargo-build.sh"), allow_single_file = True, executable = True, cfg = "exec"),
    },
)

def _cargo_test_impl(ctx):
    test_bin = ctx.actions.declare_file(ctx.label.name + "-bin")
    args = ctx.actions.args()
    args.add(ctx.executable.cargo.path)
    args.add(ctx.executable.rustc.path)
    args.add(ctx.file.manifest.path)
    args.add(_vendor_root(ctx))
    args.add(ctx.attr.package)
    args.add(ctx.attr.target_kind)
    args.add(ctx.attr.target_name)
    args.add(test_bin.path)
    ctx.actions.run(
        executable = ctx.executable._builder,
        arguments = [args],
        inputs = depset(ctx.files.srcs + ctx.files.vendor + [ctx.file.manifest]),
        tools = depset(ctx.files.toolchain + [ctx.executable.cargo, ctx.executable.rustc]),
        outputs = [test_bin],
        mnemonic = "DtfsCargoTestCompile",
        progress_message = "Compiling DTFS Rust test %s (%s)" % (ctx.label.name, ctx.attr.package),
        use_default_shell_env = False,
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
    )
    runner = ctx.actions.declare_file(ctx.label.name)
    ctx.actions.write(
        output = runner,
        content = "#!/usr/bin/env bash\nset -euo pipefail\nexec \"$(dirname \"$0\")/%s\" --nocapture \"$@\"\n" % test_bin.basename,
        is_executable = True,
    )
    return [DefaultInfo(
        executable = runner,
        runfiles = ctx.runfiles(files = [test_bin]),
    )]

cargo_test = rule(
    implementation = _cargo_test_impl,
    test = True,
    attrs = {
        "srcs": attr.label_list(allow_files = True, mandatory = True),
        "vendor": attr.label_list(allow_files = True, mandatory = True),
        "manifest": attr.label(allow_single_file = True, mandatory = True),
        "package": attr.string(mandatory = True),
        "target_kind": attr.string(default = "lib", values = ["lib", "bin", "test"]),
        "target_name": attr.string(default = ""),
        "cargo": attr.label(executable = True, allow_single_file = True, cfg = "exec", mandatory = True),
        "rustc": attr.label(executable = True, allow_single_file = True, cfg = "exec", mandatory = True),
        "toolchain": attr.label_list(allow_files = True, mandatory = True),
        "_builder": attr.label(default = Label("//bazel:cargo-test.sh"), allow_single_file = True, executable = True, cfg = "exec"),
    },
)
