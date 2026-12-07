"""Offline Starlark C unit test rule for `bazel test` without external BCR dependencies."""

def _dtfs_c_unit_test_impl(ctx):
    bin_out = ctx.actions.declare_file(ctx.label.name + "-bin")
    include_dirs = {}
    for hdr in ctx.files.hdrs:
        include_dirs[hdr.dirname] = True
    cc_expr = ctx.attr.cc if ctx.attr.cc else "$(command -v gcc-13 || command -v gcc)"
    cmd_parts = [
        cc_expr,
        "-std=gnu11",
        "-Wall",
        "-Wextra",
        "-Werror",
    ]
    for inc in sorted(include_dirs.keys()):
        cmd_parts.append("-I" + inc)
    for src in ctx.files.srcs:
        cmd_parts.append(src.path)
    cmd_parts.extend(["-o", bin_out.path])
    ctx.actions.run_shell(
        inputs = depset(ctx.files.srcs + ctx.files.hdrs),
        outputs = [bin_out],
        command = " ".join(cmd_parts),
        mnemonic = "DtfsCUnitCompile",
        progress_message = "Compiling DTFS C unit test %s" % ctx.label.name,
        use_default_shell_env = False,
        env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"},
    )
    runner = ctx.actions.declare_file(ctx.label.name)
    ctx.actions.write(
        output = runner,
        content = "#!/usr/bin/env bash\nset -euo pipefail\nexec \"$(dirname \"$0\")/%s\"\n" % bin_out.basename,
        is_executable = True,
    )
    runfiles = ctx.runfiles(files = [bin_out])
    return [DefaultInfo(executable = runner, runfiles = runfiles)]

dtfs_c_unit_test = rule(
    implementation = _dtfs_c_unit_test_impl,
    test = True,
    attrs = {
        "srcs": attr.label_list(allow_files = [".c"], mandatory = True),
        "hdrs": attr.label_list(allow_files = [".h"], default = []),
        "cc": attr.string(default = ""),
    },
)
