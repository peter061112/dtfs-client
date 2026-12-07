//! Require the same libfuse major version that the Harbor runtime image ships.
//! fuser's official `libfuse` feature probes fuse3 first but can fall back to
//! fuse2; DTFS intentionally fails the build instead of silently changing ABI.
use std::process::Command;

fn main() {
    for variable in [
        "PKG_CONFIG",
        "PKG_CONFIG_PATH",
        "PKG_CONFIG_LIBDIR",
        "PKG_CONFIG_SYSROOT_DIR",
    ] {
        println!("cargo:rerun-if-env-changed={variable}");
    }
    let executable = std::env::var_os("PKG_CONFIG").unwrap_or_else(|| "pkg-config".into());
    let status = Command::new(executable)
        .args(["--atleast-version=3.0", "fuse3"])
        .status()
        .expect("DTFS FUSE build requires pkg-config from the Camel-prepared toolchain");
    assert!(
        status.success(),
        "DTFS requires libfuse3 development files from Camel (fuse3 >= 3.0); do not fall back to libfuse2 or pure syscall mounting"
    );
}
