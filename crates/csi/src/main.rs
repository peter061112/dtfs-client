use dtfs_csi::{
    csi::{
        controller_server::ControllerServer, identity_server::IdentityServer,
        node_server::NodeServer,
    },
    Driver,
};
use std::path::PathBuf;

/// Node options. Kubelet registration is opt-in: legacy controller and
/// standalone node processes without `--registration-socket` behave exactly
/// as before.
struct NodeOptions {
    registration_socket: Option<PathBuf>,
    plugin_socket: PathBuf,
    driver_name: String,
}

fn node_options() -> Result<NodeOptions, String> {
    let mut registration_socket = std::env::var("DTFS_REGISTRATION_SOCKET")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from);
    let mut plugin_socket = std::env::var("DTFS_PLUGIN_SOCKET")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/plugin/csi.sock"));
    let mut driver_name = std::env::var("DTFS_CSI_DRIVER_NAME")
        .ok()
        .filter(|value| !value.is_empty())
        .unwrap_or_else(|| dtfs_csi::capabilities::DRIVER_NAME.to_owned());
    let mut args = std::env::args().skip(1);
    while let Some(argument) = args.next() {
        match argument.as_str() {
            "--registration-socket" => {
                registration_socket =
                    Some(PathBuf::from(args.next().ok_or_else(|| {
                        "--registration-socket needs a path".to_string()
                    })?));
            }
            "--plugin-socket" => {
                plugin_socket = PathBuf::from(
                    args.next()
                        .ok_or_else(|| "--plugin-socket needs a path".to_string())?,
                );
            }
            "--driver-name" => {
                driver_name = args
                    .next()
                    .ok_or_else(|| "--driver-name needs a value".to_string())?;
            }
            other => return Err(format!("unknown argument {other}")),
        }
    }
    Ok(NodeOptions {
        registration_socket,
        plugin_socket,
        driver_name,
    })
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // B11-C4 capability ledger: a machine-readable manifest of the advertised
    // controller/node capability sets and the supported/not-applicable verdict
    // (with reason) of every CSI RPC. Emitted before any environment or
    // backend access so the B11 gate can diff declared vs tested offline.
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.len() == 1 && args[0] == "--print-capabilities" {
        print!("{}", dtfs_csi::capabilities::manifest_json_pretty());
        return Ok(());
    }
    let options = node_options().map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let required = |key: &str| std::env::var(key).map_err(|_| format!("{key} is required"));
    let socket = PathBuf::from(required("DTFS_CSI_SOCKET")?);
    if !socket.is_absolute() {
        return Err("CSI socket path must be absolute".into());
    }
    let state_file = PathBuf::from(required("DTFS_CSI_STATE")?);
    // Private sockets must never live under kubelet's plugin watch dirs.
    // Default to `<state_dir>/internal`, overridable for unusual layouts.
    let internal_dir = std::env::var("DTFS_CSI_INTERNAL_DIR")
        .ok()
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| {
            state_file
                .parent()
                .map(|parent| parent.join("internal"))
                .unwrap_or_else(|| PathBuf::from("/run/dtfs-csi"))
        });
    let node_id = required("DTFS_NODE_ID")?;
    let client_binary =
        PathBuf::from(std::env::var("DTFS_CLIENT_BINARY").unwrap_or_else(|_| "dtfs".into()));
    // Bind-only kernel nodes have no Rust HTTP control plane: neither setting
    // is required. Setting only one of them is a configuration error.
    let endpoint = std::env::var("DTFS_ENDPOINT")
        .ok()
        .filter(|value| !value.is_empty());
    let token_file = std::env::var("DTFS_TOKEN_FILE")
        .ok()
        .filter(|value| !value.is_empty());
    let mut driver = match (endpoint, token_file) {
        (Some(endpoint), Some(token_file)) => Driver::open(
            state_file,
            endpoint,
            PathBuf::from(token_file),
            node_id,
            client_binary,
        )?,
        (None, None) => Driver::open_local(state_file, node_id, client_binary)?,
        _ => {
            return Err(
                "DTFS_ENDPOINT and DTFS_TOKEN_FILE must be set together, or both omitted for a bind-only node"
                    .into(),
            )
        }
    };
    driver = driver.with_driver_name(&options.driver_name)?;
    if let Some(raw_enabled) = std::env::var("DTFS_ENABLED_DRIVERS")
        .ok()
        .filter(|value| !value.is_empty())
    {
        let list: Vec<String> = raw_enabled
            .split(',')
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .collect();
        driver = driver.with_enabled_drivers(list)?;
    }
    if let Some(raw_shared) = std::env::var("DTFS_CSI_SHARED_MOUNT_ROOT")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_shared_mount_root(PathBuf::from(raw_shared))?;
    }
    if let Some(raw_cache_root) = std::env::var("DTFS_CSI_DEFAULT_CACHE_ROOT")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_default_cache_root(PathBuf::from(raw_cache_root))?;
    }
    if let Some(raw_clientd) = std::env::var("DTFS_CLIENTD_BINARY")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_clientd_binary(PathBuf::from(raw_clientd));
    }
    if let Some(raw_bind_host) = std::env::var("DTFS_CLIENTD_BIND_HOST")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_clientd_bind_host(raw_bind_host);
    }
    if let Some(raw_fuse_rpc) = std::env::var("DTFS_FUSE_RPC_ENDPOINT")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_fuse_rpc_endpoint(raw_fuse_rpc);
    }
    if let Some(raw_cgroup) = std::env::var("DTFS_CSI_CGROUP_ROOT")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_cgroup_root(PathBuf::from(raw_cgroup));
    }
    if let Some(raw_delegate) = std::env::var("DTFS_FUSE_DELEGATE_SOCKET")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_fuse_delegate_socket(PathBuf::from(raw_delegate));
    }
    if let Some(raw_profiles) = std::env::var("DTFS_CSI_BIND_PROFILES")
        .ok()
        .filter(|value| !value.is_empty())
    {
        driver = driver.with_bind_profiles(dtfs_csi::parse_bind_profiles(&raw_profiles)?);
    }
    match (
        std::env::var("DTFS_KERNEL_SERVER").ok(),
        std::env::var_os("DTFS_KERNEL_GUARD_BINARY"),
    ) {
        (Some(server), Some(guard)) => {
            let allowed_prefixes = match std::env::var("DTFS_KERNEL_ALLOWED_PREFIXES")
                .ok()
                .filter(|value| !value.is_empty())
            {
                Some(raw) => dtfs_csi::kernel::parse_allowed_prefixes(&raw)?,
                None => dtfs_csi::kernel::default_allowed_prefixes(),
            };
            let node_policy = match std::env::var("DTFS_KERNEL_NODE_POLICY")
                .ok()
                .filter(|value| !value.is_empty())
            {
                Some(raw) => dtfs_csi::kernel::KernelNodePolicy::parse(&raw)?,
                None => dtfs_csi::kernel::KernelNodePolicy::default(),
            };
            let mut kernel_mount =
                dtfs_csi::kernel::KernelMount::new(&server, PathBuf::from(guard))?
                    .with_policy(allowed_prefixes, node_policy)?;
            if let Some(raw_data_server) = std::env::var("DTFS_KERNEL_DATA_SERVER")
                .ok()
                .filter(|value| !value.is_empty())
            {
                kernel_mount = kernel_mount.with_data_server(&raw_data_server)?;
            }
            driver = driver.with_kernel_mount(kernel_mount);
        }
        (None, None) => {}
        _ => return Err(
            "both DTFS_KERNEL_SERVER and DTFS_KERNEL_GUARD_BINARY are required for native mounts"
                .into(),
        ),
    }
    // Real tonic services listen on a private socket; the public socket is
    // served by the h2 authority guard (kubelet sends an encoded socket path
    // as :authority, which hyper would reject).
    let internal = dtfs_csi::udsguard::internal_socket(&internal_dir, &socket)
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
    let internal_listener = dtfs_csi::udsguard::bind_private_socket(&internal)
        .await
        .map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;

    // One shutdown source for both the CSI socket and the registration socket.
    let (shutdown_tx, shutdown_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        use tokio::signal::unix::{signal, SignalKind};
        let mut term = match signal(SignalKind::terminate()) {
            Ok(term) => term,
            Err(_) => return,
        };
        let mut int = match signal(SignalKind::interrupt()) {
            Ok(int) => int,
            Err(_) => return,
        };
        tokio::select! {
            _ = term.recv() => {}
            _ = int.recv() => {}
        }
        let _ = shutdown_tx.send(true);
    });

    let csi_server = tonic::transport::Server::builder()
        .add_service(IdentityServer::new(driver.clone()).max_decoding_message_size(1 << 20))
        .add_service(ControllerServer::new(driver.clone()).max_decoding_message_size(1 << 20))
        .add_service(NodeServer::new(driver).max_decoding_message_size(1 << 20))
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::UnixListenerStream::new(internal_listener),
            dtfs_csi::registration::wait_for_shutdown(shutdown_rx.clone()),
        );
    let csi_proxy = dtfs_csi::udsguard::serve_proxy(
        socket.clone(),
        internal.clone(),
        0o600,
        dtfs_csi::registration::wait_for_shutdown(shutdown_rx.clone()),
    );
    let csi = async {
        let (server_result, proxy_result) = tokio::join!(csi_server, csi_proxy);
        server_result.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        proxy_result.map_err(|e| -> Box<dyn std::error::Error> { e.into() })?;
        Ok::<(), Box<dyn std::error::Error>>(())
    };
    let registration = async {
        match options.registration_socket {
            Some(registration_socket) => dtfs_csi::registration::serve(
                registration_socket,
                internal_dir.clone(),
                dtfs_csi::registration::RegistrationService::new(
                    &options.driver_name,
                    options.plugin_socket.to_string_lossy(),
                ),
                dtfs_csi::registration::wait_for_shutdown(shutdown_rx.clone()),
            )
            .await
            .map_err(|e| -> Box<dyn std::error::Error> { e.into() }),
            None => Ok(()),
        }
    };
    let (csi_result, registration_result) = tokio::join!(csi, registration);
    dtfs_csi::udsguard::cleanup_internal(&internal);
    let _ = std::fs::remove_file(&socket);
    csi_result?;
    registration_result?;
    Ok(())
}
