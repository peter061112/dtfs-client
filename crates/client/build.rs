fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Same pattern as crates/csi/build.rs: compiler crates and platform
    // binaries resolve via Camel. The FUSE metadata contract is frozen in
    // proto/fuse/v1/fuse.proto; the include path must cover proto/.
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    let include = protoc_bin_vendored::include_path()?;
    let proto_root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../proto");
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile(
            &[proto_root.join("fuse/v1/fuse.proto")],
            &[proto_root.as_path(), include.as_path()],
        )?;
    println!("cargo:rerun-if-changed=../../proto/fuse/v1/fuse.proto");
    Ok(())
}
