//! Kubelet plugin registration endpoint (CSI v1 registration protocol).
//!
//! The node DaemonSet mounts `/var/lib/kubelet/plugins_registry` at
//! `/registration`; this module creates the registrar-style
//! `<driver>-reg.sock` itself and answers `GetInfo` with the kubelet handler
//! type `CSIPlugin` (not the driver name), the advertised CSI endpoint
//! (`/plugin/csi.sock`, matching the plugin-dir mount) and `["1.0.0"]`. No
//! node-driver-registrar sidecar is required. `NotifyRegistrationStatus` is
//! accepted and logged; kubelet does not require it for basic registration.
//! The real service listens on `<state_dir>/internal/<name>.sock`, outside the
//! kubelet watch directories, behind the UDS authority guard.

use std::path::PathBuf;

pub mod pb {
    tonic::include_proto!("pluginregistration");
}

use pb::registration_server::{Registration, RegistrationServer};
use pb::{InfoRequest, InfoResponse, RegistrationStatus, RegistrationStatusResponse};

/// Kubelet dispatches registration sockets by plugin *handler type*, not by
/// CSI driver name. A working CDS registration socket on dtfs-dev returns
/// `CSIPlugin`; returning the driver name yields
/// "no handler registered for plugin type: <driver>".
pub const PLUGIN_TYPE: &str = "CSIPlugin";

#[derive(Clone)]
pub struct RegistrationService {
    driver_name: String,
    endpoint: String,
    versions: Vec<String>,
}

impl RegistrationService {
    pub fn new(driver_name: impl Into<String>, endpoint: impl Into<String>) -> Self {
        Self {
            driver_name: driver_name.into(),
            endpoint: endpoint.into(),
            // kubelet parses each entry as semver and rejects the plugin on
            // illegal strings (observed: `illegal version string "v1"`); a
            // working CDS registration socket reports "1.0.0".
            versions: vec!["1.0.0".into()],
        }
    }
}

#[tonic::async_trait]
impl Registration for RegistrationService {
    async fn get_info(
        &self,
        _: tonic::Request<InfoRequest>,
    ) -> Result<tonic::Response<InfoResponse>, tonic::Status> {
        Ok(tonic::Response::new(InfoResponse {
            r#type: PLUGIN_TYPE.into(),
            name: self.driver_name.clone(),
            endpoint: self.endpoint.clone(),
            versions: self.versions.clone(),
        }))
    }

    async fn notify_registration_status(
        &self,
        request: tonic::Request<RegistrationStatus>,
    ) -> Result<tonic::Response<RegistrationStatusResponse>, tonic::Status> {
        let status = request.into_inner();
        if !status.plugin_registered {
            eprintln!("dtfs-csi: kubelet registration failed: {}", status.error);
        }
        Ok(tonic::Response::new(RegistrationStatusResponse {}))
    }
}

/// UDS guard: the real registration service listens on a private
/// `<socket>.internal` (0600) and the public socket is served by the h2
/// authority-normalizing proxy (kubelet sends a percent-encoded socket path as
/// `:authority`, which hyper rejects). 0666 is the registrar convention for
/// the public socket.
pub async fn serve(
    socket: PathBuf,
    internal_dir: PathBuf,
    service: RegistrationService,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), String> {
    let internal = crate::udsguard::internal_socket(&internal_dir, &socket)?;
    let listener = crate::udsguard::bind_private_socket(&internal).await?;
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        shutdown.await;
        let _ = stop_tx.send(true);
    });
    let server = tonic::transport::Server::builder()
        .add_service(RegistrationServer::new(service))
        .serve_with_incoming_shutdown(
            tokio_stream::wrappers::UnixListenerStream::new(listener),
            crate::udsguard::wait_for_shutdown(stop_rx.clone()),
        );
    let proxy = crate::udsguard::serve_proxy(
        socket,
        internal.clone(),
        0o666,
        crate::udsguard::wait_for_shutdown(stop_rx),
    );
    let (server_result, proxy_result) = tokio::join!(server, proxy);
    crate::udsguard::cleanup_internal(&internal);
    server_result.map_err(|e| format!("registration server: {e}"))?;
    proxy_result?;
    Ok(())
}

pub use crate::udsguard::wait_for_shutdown;

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;
    use std::time::Duration;
    use tower::service_fn;

    fn temp_socket(tag: &str) -> PathBuf {
        std::env::temp_dir().join(format!(
            "dtfs-registration-{tag}-{}.sock",
            std::process::id()
        ))
    }

    fn internal_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "dtfs-registration-internal-{tag}-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    async fn connect(
        socket: &Path,
    ) -> pb::registration_client::RegistrationClient<tonic::transport::Channel> {
        let path = socket.to_owned();
        let channel = tonic::transport::Endpoint::try_from("http://localhost")
            .unwrap()
            .connect_with_connector(service_fn(move |_| {
                tokio::net::UnixStream::connect(path.clone())
            }))
            .await
            .expect("registration socket unavailable");
        pb::registration_client::RegistrationClient::new(channel)
    }

    #[tokio::test]
    async fn get_info_answers_over_uds_and_socket_is_removed() {
        let socket = temp_socket("info");
        let _ = std::fs::remove_file(&socket);
        let internal_dir = internal_dir("info");
        let internal = crate::udsguard::internal_socket(&internal_dir, &socket).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server_socket = socket.clone();
        let server_internal_dir = internal_dir.clone();
        let server = tokio::spawn(async move {
            serve(
                server_socket,
                server_internal_dir,
                RegistrationService::new("csi.dtfs.io", "/plugin/csi.sock"),
                wait_for_shutdown(stop_rx),
            )
            .await
        });
        let mut client = None;
        for _ in 0..100 {
            if socket.exists() {
                if let Ok(connected) =
                    tokio::time::timeout(Duration::from_millis(200), connect(&socket)).await
                {
                    client = Some(connected);
                    break;
                }
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut client = client.expect("registration server did not start");
        let info = client.get_info(InfoRequest {}).await.unwrap().into_inner();
        assert_eq!(info.r#type, "CSIPlugin");
        assert_eq!(info.name, "csi.dtfs.io");
        assert_eq!(info.endpoint, "/plugin/csi.sock");
        assert_eq!(info.versions, vec!["1.0.0".to_string()]);
        let status = client
            .notify_registration_status(RegistrationStatus {
                plugin_registered: true,
                error: String::new(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(status, RegistrationStatusResponse {});
        let _ = stop_tx.send(true);
        let result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("registration server hung")
            .expect("registration task panicked");
        assert!(result.is_ok(), "{result:?}");
        assert!(!socket.exists(), "registration socket must be cleaned up");
        assert!(
            !internal.exists(),
            "internal registration socket must be cleaned up"
        );
        assert!(
            !internal_dir.exists(),
            "private internal dir must be removed"
        );
        assert!(
            !internal.starts_with(crate::udsguard::KUBELET_PLUGINS_REGISTRY),
            "internal socket must not be watched by kubelet"
        );
        let _ = std::fs::remove_dir_all(&internal_dir);
    }

    fn read_varint(bytes: &[u8], offset: &mut usize) -> u64 {
        let mut value = 0u64;
        let mut shift = 0;
        loop {
            let byte = bytes[*offset];
            *offset += 1;
            value |= u64::from(byte & 0x7f) << shift;
            if byte & 0x80 == 0 {
                return value;
            }
            shift += 7;
        }
    }

    /// Decode length-delimited string fields by wire tag, mirroring kubelet's
    /// protobuf decoder for the 4-field InfoResponse.
    fn length_delimited_fields(bytes: &[u8]) -> Vec<(u64, String)> {
        let mut fields = Vec::new();
        let mut offset = 0;
        while offset < bytes.len() {
            let tag = read_varint(bytes, &mut offset);
            assert_eq!(tag & 0x7, 2, "all fields are length-delimited");
            let len = read_varint(bytes, &mut offset) as usize;
            let value = &bytes[offset..offset + len];
            offset += len;
            fields.push((tag >> 3, String::from_utf8(value.to_vec()).unwrap()));
        }
        fields
    }

    #[test]
    fn info_response_uses_kubelets_four_field_schema() {
        use prost::Message;
        let info = InfoResponse {
            r#type: PLUGIN_TYPE.into(),
            name: "csi.dtfs.io".into(),
            endpoint: "/var/lib/kubelet/plugins/csi.dtfs.io/csi.sock".into(),
            versions: vec!["1.0.0".into()],
        };
        let fields = length_delimited_fields(&info.encode_to_vec());
        assert_eq!(
            fields,
            vec![
                (1, "CSIPlugin".to_string()),
                (2, "csi.dtfs.io".to_string()),
                (
                    3,
                    "/var/lib/kubelet/plugins/csi.dtfs.io/csi.sock".to_string()
                ),
                (4, "1.0.0".to_string()),
            ],
            "kubelet reads field1=type, field2=name, field3=endpoint, field4=versions"
        );
    }

    #[tokio::test]
    async fn internal_socket_still_serves_tonic_directly() {
        let socket = temp_socket("internal");
        let _ = std::fs::remove_file(&socket);
        let internal_dir = internal_dir("direct");
        let internal = crate::udsguard::internal_socket(&internal_dir, &socket).unwrap();
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server_socket = socket.clone();
        let server_internal_dir = internal_dir.clone();
        let server = tokio::spawn(async move {
            serve(
                server_socket,
                server_internal_dir,
                RegistrationService::new("csi.dtfs.io", "/plugin/csi.sock"),
                wait_for_shutdown(stop_rx),
            )
            .await
        });
        for _ in 0..100 {
            if internal.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let mut client = connect(&internal).await;
        let info = client.get_info(InfoRequest {}).await.unwrap().into_inner();
        assert_eq!(info.r#type, "CSIPlugin");
        assert_eq!(info.name, "csi.dtfs.io");
        let _ = stop_tx.send(true);
        let result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("registration server hung")
            .expect("registration task panicked");
        assert!(result.is_ok(), "{result:?}");
        assert!(!internal.exists(), "internal socket must be cleaned up");
        assert!(!socket.exists());
        let _ = std::fs::remove_dir_all(&internal_dir);
    }

    #[tokio::test]
    async fn encoded_authority_get_info_and_abrupt_connections_through_guard() {
        use prost::Message;
        let socket = temp_socket("authority");
        let _ = std::fs::remove_file(&socket);
        let internal_dir = internal_dir("authority");
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let server_socket = socket.clone();
        let server_internal_dir = internal_dir.clone();
        let server = tokio::spawn(async move {
            serve(
                server_socket,
                server_internal_dir,
                RegistrationService::new("csi.dtfs.io", "/plugin/csi.sock"),
                wait_for_shutdown(stop_rx),
            )
            .await
        });
        for _ in 0..100 {
            if socket.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        // Abrupt connect/drop must not take the guard down.
        let abrupt = tokio::net::UnixStream::connect(&socket).await.unwrap();
        drop(abrupt);
        tokio::time::sleep(Duration::from_millis(50)).await;

        let authority = "%2Fvar%2Flib%2Fkubelet%2Fplugins_registry%2Fcsi.sock";
        let path = "/pluginregistration.Registration/GetInfo";
        let data = crate::udsguard::raw_h2::unary(&socket, authority, path, &[])
            .await
            .expect("guarded GetInfo");
        let info = pb::InfoResponse::decode(&data[5..]).expect("InfoResponse");
        assert_eq!(info.r#type, "CSIPlugin");
        assert_eq!(info.name, "csi.dtfs.io");
        assert_eq!(info.endpoint, "/plugin/csi.sock");
        assert_eq!(info.versions, vec!["1.0.0".to_string()]);

        // Multi-connection concurrency through the guard.
        let (first, second) = tokio::join!(
            crate::udsguard::raw_h2::unary(&socket, authority, path, &[]),
            crate::udsguard::raw_h2::unary(&socket, authority, path, &[])
        );
        for data in [first.unwrap(), second.unwrap()] {
            let info = pb::InfoResponse::decode(&data[5..]).expect("concurrent InfoResponse");
            assert_eq!(info.r#type, "CSIPlugin");
            assert_eq!(info.name, "csi.dtfs.io");
        }

        let _ = stop_tx.send(true);
        let result = tokio::time::timeout(Duration::from_secs(10), server)
            .await
            .expect("registration server hung")
            .expect("registration task panicked");
        assert!(result.is_ok(), "{result:?}");
        assert!(!socket.exists());
        let internal = crate::udsguard::internal_socket(&internal_dir, &socket).unwrap();
        assert!(!internal.exists());
        let _ = std::fs::remove_dir_all(&internal_dir);
    }
}
