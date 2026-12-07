"""Static DTFS C client module build against the host Linux 6.8+ kbuild tree.

The action reads the host kbuild headers and compiler read-only from the
sandbox (defaulting to the running kernel's `/lib/modules/$(uname -r)/build`
or an explicit `kdir` / `DTFS_KDIR` override). `kernel/build.sh` validates the
resulting `vermagic` and records the target kernel, compiler, and
`Module.symvers` SHA-256 in the build receipt.
"""

def _kernel_module_impl(ctx):
    module = ctx.actions.declare_file(ctx.label.name + ".ko")
    receipt = ctx.actions.declare_file(ctx.label.name + ".receipt.json")
    log = ctx.actions.declare_file(ctx.label.name + ".build.log")
    args = ctx.actions.args()
    args.add(ctx.executable.builder.path)
    args.add(ctx.attr.kdir)
    args.add(ctx.attr.cc)
    args.add(module.path)
    args.add(receipt.path)
    args.add(log.path)
    ctx.actions.run(
        executable = ctx.executable._wrapper,
        arguments = [args],
        inputs = depset(ctx.files.srcs),
        tools = depset([ctx.executable.builder]),
        outputs = [module, receipt, log],
        env = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LANG": "C.UTF-8", "DTFS_KERNEL_BUILD_JOBS": "2"},
        use_default_shell_env = False,
        mnemonic = "DtfsKernelStaticBuild",
        progress_message = "Statically compiling DTFS kernel client module (no module load)",
    )
    return [DefaultInfo(files = depset([module, receipt, log]))]

kernel_module = rule(
    implementation = _kernel_module_impl,
    attrs = {
        "srcs": attr.label_list(allow_files = True, mandatory = True),
        "kdir": attr.string(default = ""),
        "cc": attr.string(default = ""),
        "builder": attr.label(default = Label("//:kernel/build.sh"), allow_single_file = True, executable = True, cfg = "exec"),
        "_wrapper": attr.label(default = Label("//bazel:kernel-build.sh"), allow_single_file = True, executable = True, cfg = "exec"),
    },
)
