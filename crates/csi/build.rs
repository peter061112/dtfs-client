fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Both the compiler crates and their platform binaries are resolved via Camel.
    std::env::set_var("PROTOC", protoc_bin_vendored::protoc_bin_path()?);
    let include = protoc_bin_vendored::include_path()?;
    tonic_build::configure()
        .build_server(true)
        .build_client(true)
        .compile(
            &["proto/csi.proto", "proto/pluginregistration.proto"],
            &[std::path::Path::new("proto"), &include],
        )?;
    println!("cargo:rerun-if-changed=proto/csi.proto");
    println!("cargo:rerun-if-changed=proto/pluginregistration.proto");
    Ok(())
}
