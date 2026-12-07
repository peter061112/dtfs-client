//! B11-C4 per-RPC capability ledger and machine-readable manifest.
//!
//! One table is the source of truth for three surfaces:
//!
//! * the Identity/Controller/Node capability RPC responses (so the runtime
//!   advertisement cannot drift from the manifest),
//! * the UNIMPLEMENTED status messages of RPCs the driver refuses, and
//! * `dtfs-csi --print-capabilities`, a JSON document the B11 gate diffs
//!   against the RPCs it actually exercises (declared vs tested).
//!
//! Verdict vocabulary (QA-001 B11-C4):
//!
//! * [`Verdict::Supported`] — the driver serves the RPC with real behavior
//!   (mandatory service RPCs, or RPCs whose capability is advertised). The
//!   gate MUST exercise it; silence is a failure, not a skip.
//! * [`Verdict::NotApplicable`] — the CSI spec defines the RPC but a DTFS
//!   network file volume has no such operation (attach/detach). It is not
//!   advertised and returns UNIMPLEMENTED.
//! * [`Verdict::NotAdvertised`] — the RPC is deliberately outside the
//!   advertised capability set; it returns UNIMPLEMENTED.
//!
//! Every RPC of every service in the vendored `proto/csi.proto` gets a row
//! either in [`RPC_LEDGER`] (Identity/Controller/Node) or in
//! [`UNSERVED_SERVICES`] (the alpha GroupController service). The unit test
//! `ledger_covers_every_proto_rpc` parses the vendored proto and fails if a
//! proto upgrade adds an RPC the ledger does not classify — no silent skips.
use serde_json::{json, Value};
use tonic::Status;

/// The CSI spec revision the vendored `proto/csi.proto` was taken from.
pub const CSI_SPEC: &str = "csi.v1 (1.9)";
/// The driver name reported by GetPluginInfo and rendered by the operator.
pub const DRIVER_NAME: &str = "csi.dtfs.io";

/// `PluginCapability.Service.Type` values advertised by GetPluginCapabilities.
/// Only CONTROLLER_SERVICE: no topology constraints and no (alpha) group
/// controller service.
pub const PLUGIN_SERVICE_CAPABILITIES: &[i32] = &[1];

/// `ControllerServiceCapability.RPC.Type` values advertised by
/// ControllerGetCapabilities: CREATE_DELETE_VOLUME, LIST_VOLUMES,
/// GET_CAPACITY, CREATE_DELETE_SNAPSHOT, LIST_SNAPSHOTS, CLONE_VOLUME,
/// EXPAND_VOLUME.
pub const CONTROLLER_RPC_CAPABILITIES: &[i32] = &[1, 3, 4, 5, 6, 7, 9];

/// `NodeServiceCapability.RPC.Type` values advertised by
/// NodeGetCapabilities: STAGE_UNSTAGE_VOLUME, GET_VOLUME_STATS,
/// VOLUME_MOUNT_GROUP.
pub const NODE_RPC_CAPABILITIES: &[i32] = &[1, 2, 6];

/// B11-C4 fail-closed rule, echoed in the manifest so the gate can quote it.
pub const READY_TO_USE_RULE: &str = "VolumeSnapshot.ready_to_use is true only after the backend \
    confirms the snapshot is durable (server `durable:true`: the checkpointed/S3-backed snapshot \
    table). A snapshot whose capture is local-only, uploading, failed, or READY without that \
    confirmation reports ready_to_use=false, and CreateVolume from such a snapshot fails closed \
    with FAILED_PRECONDITION instead of restoring non-durable bytes.";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    Supported,
    NotApplicable,
    NotAdvertised,
}

impl Verdict {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Supported => "supported",
            Self::NotApplicable => "not-applicable",
            Self::NotAdvertised => "not-advertised",
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct RpcCapability {
    pub service: &'static str,
    pub rpc: &'static str,
    pub verdict: Verdict,
    /// Advertised `ControllerServiceCapability.RPC.Type` /
    /// `NodeServiceCapability.RPC.Type` enum values covering this RPC, when
    /// the capability that covers it is advertised. Mandatory service RPCs
    /// (Identity, Controller/Node capabilities, validation, publish/unpublish)
    /// have no enum of their own and carry an empty slice. One RPC may carry
    /// several values: CreateVolume realizes both CREATE_DELETE_VOLUME and
    /// CLONE_VOLUME.
    pub capabilities: &'static [i32],
    /// Why the verdict is what it is; also the UNIMPLEMENTED message for
    /// refused RPCs.
    pub reason: &'static str,
}

const fn row(
    service: &'static str,
    rpc: &'static str,
    verdict: Verdict,
    capabilities: &'static [i32],
    reason: &'static str,
) -> RpcCapability {
    RpcCapability {
        service,
        rpc,
        verdict,
        capabilities,
        reason,
    }
}

/// The 25 RPCs of the Identity, Controller and Node services the plugin
/// serves, in proto order. The B11 gate's inventory table uses the same
/// (service, rpc) keys.
pub const RPC_LEDGER: &[RpcCapability] = &[
    // ---- Identity (all mandatory) ----
    row(
        "Identity",
        "GetPluginInfo",
        Verdict::Supported,
        &[],
        "mandatory identity handshake: returns name csi.dtfs.io and the vendor version",
    ),
    row(
        "Identity",
        "GetPluginCapabilities",
        Verdict::Supported,
        &[],
        "mandatory identity handshake: advertises CONTROLLER_SERVICE only (no topology, no group controller)",
    ),
    row(
        "Identity",
        "Probe",
        Verdict::Supported,
        &[],
        "mandatory identity handshake: ready after a backend status probe when the HTTP control plane is configured; bind-only nodes are ready without it",
    ),
    // ---- Controller ----
    row(
        "Controller",
        "CreateVolume",
        Verdict::Supported,
        &[1, 7],
        "dynamic and static provisioning, idempotent name replay, and clone/restore content sources (CREATE_DELETE_VOLUME + CLONE_VOLUME)",
    ),
    row(
        "Controller",
        "DeleteVolume",
        Verdict::Supported,
        &[1],
        "removes the backend tree through remove_tree; idempotent for unknown volume ids",
    ),
    row(
        "Controller",
        "ControllerPublishVolume",
        Verdict::NotApplicable,
        &[],
        "file volume: CSIDriver attachRequired=false and a network file volume has no attach step in the CSI protocol",
    ),
    row(
        "Controller",
        "ControllerUnpublishVolume",
        Verdict::NotApplicable,
        &[],
        "same as ControllerPublishVolume: attachRequired=false, no detach step exists",
    ),
    row(
        "Controller",
        "ValidateVolumeCapabilities",
        Verdict::Supported,
        &[],
        "mandatory Controller RPC under CONTROLLER_SERVICE: confirms dtfs mount capabilities and rejects block/non-dtfs capabilities with a message",
    ),
    row(
        "Controller",
        "ListVolumes",
        Verdict::Supported,
        &[3],
        "lists ready registry volumes with pagination (controller capability LIST_VOLUMES)",
    ),
    row(
        "Controller",
        "GetCapacity",
        Verdict::Supported,
        &[4],
        "reports backend available bytes (controller capability GET_CAPACITY)",
    ),
    row(
        "Controller",
        "ControllerGetCapabilities",
        Verdict::Supported,
        &[],
        "mandatory Controller RPC under CONTROLLER_SERVICE: returns the advertised capability set",
    ),
    row(
        "Controller",
        "CreateSnapshot",
        Verdict::Supported,
        &[5],
        "durable snapshots via the backend snapshot RPC and local-first capture; ready_to_use stays false until the backend confirms durable",
    ),
    row(
        "Controller",
        "DeleteSnapshot",
        Verdict::Supported,
        &[5],
        "deletes the backend snapshot; idempotent for unknown snapshot ids",
    ),
    row(
        "Controller",
        "ListSnapshots",
        Verdict::Supported,
        &[6],
        "lists snapshot records with id/source filters and pagination; refreshes local-first states from the backend",
    ),
    row(
        "Controller",
        "ControllerExpandVolume",
        Verdict::Supported,
        &[9],
        "online quota growth through quota_set; reports node_expansion_required=false because a file volume has no node-side growth step",
    ),
    row(
        "Controller",
        "ControllerGetVolume",
        Verdict::NotAdvertised,
        &[],
        "GET_VOLUME (controller capability 12) is not in the advertised set [1,3,4,5,6,7,9]",
    ),
    row(
        "Controller",
        "ControllerModifyVolume",
        Verdict::NotAdvertised,
        &[],
        "MODIFY_VOLUME (controller capability 14) is not in the advertised set [1,3,4,5,6,7,9]; mutable_parameters are rejected",
    ),
    // ---- Node ----
    row(
        "Node",
        "NodeStageVolume",
        Verdict::Supported,
        &[1, 6],
        "stages the DTFS FUSE process or guarded native kernel mount, verifies mountinfo, and applies volume_mount_group in O(1) on root (STAGE_UNSTAGE_VOLUME + VOLUME_MOUNT_GROUP)",
    ),
    row(
        "Node",
        "NodeUnstageVolume",
        Verdict::Supported,
        &[1],
        "refuses staged volumes with published targets, then unmounts the verified DTFS mount",
    ),
    row(
        "Node",
        "NodePublishVolume",
        Verdict::Supported,
        &[6],
        "mandatory Node RPC: bind-mounts the staged DTFS mount at the target, optionally read-only, and enforces volume_mount_group (fsGroup) on root in O(1) (VOLUME_MOUNT_GROUP)",
    ),
    row(
        "Node",
        "NodeUnpublishVolume",
        Verdict::Supported,
        &[],
        "mandatory Node RPC: unmounts the recorded publish target",
    ),
    row(
        "Node",
        "NodeGetVolumeStats",
        Verdict::Supported,
        &[2],
        "statvfs(3) on the volume path, per-PV when the mount is statfs_usage=path (node capability GET_VOLUME_STATS)",
    ),
    row(
        "Node",
        "NodeExpandVolume",
        Verdict::NotAdvertised,
        &[],
        "EXPAND_VOLUME (node capability 3) is not in [1,2]; online growth happens in ControllerExpandVolume with node_expansion_required=false, so kubelet never calls this RPC",
    ),
    row(
        "Node",
        "NodeGetCapabilities",
        Verdict::Supported,
        &[],
        "mandatory Node RPC: returns the advertised node capability set",
    ),
    row(
        "Node",
        "NodeGetInfo",
        Verdict::Supported,
        &[],
        "mandatory Node RPC: returns the node id and max_volumes_per_node for kubelet registration",
    ),
];

/// Services in the vendored proto that the driver does not serve at all.
/// The CO never calls them because the matching plugin capability is not
/// advertised; tonic answers UNIMPLEMENTED for the unknown service.
pub struct UnservedService {
    pub service: &'static str,
    pub rpcs: &'static [&'static str],
    pub reason: &'static str,
}

pub const UNSERVED_SERVICES: &[UnservedService] = &[UnservedService {
    service: "GroupController",
    rpcs: &[
        "GroupControllerGetCapabilities",
        "CreateVolumeGroupSnapshot",
        "DeleteVolumeGroupSnapshot",
        "GetVolumeGroupSnapshot",
    ],
    reason: "alpha group-snapshot service: GROUP_CONTROLLER_SERVICE is not advertised by GetPluginCapabilities and the service is not registered",
}];

pub fn controller_capability_name(value: i32) -> &'static str {
    match value {
        1 => "CREATE_DELETE_VOLUME",
        2 => "PUBLISH_UNPUBLISH_VOLUME",
        3 => "LIST_VOLUMES",
        4 => "GET_CAPACITY",
        5 => "CREATE_DELETE_SNAPSHOT",
        6 => "LIST_SNAPSHOTS",
        7 => "CLONE_VOLUME",
        8 => "PUBLISH_READONLY",
        9 => "EXPAND_VOLUME",
        10 => "LIST_VOLUMES_PUBLISHED_NODES",
        11 => "VOLUME_CONDITION",
        12 => "GET_VOLUME",
        13 => "SINGLE_NODE_MULTI_WRITER",
        14 => "MODIFY_VOLUME",
        _ => "UNKNOWN",
    }
}

pub fn node_capability_name(value: i32) -> &'static str {
    match value {
        1 => "STAGE_UNSTAGE_VOLUME",
        2 => "GET_VOLUME_STATS",
        3 => "EXPAND_VOLUME",
        4 => "VOLUME_CONDITION",
        5 => "SINGLE_NODE_MULTI_WRITER",
        6 => "VOLUME_MOUNT_GROUP",
        _ => "UNKNOWN",
    }
}

pub fn plugin_service_name(value: i32) -> &'static str {
    match value {
        1 => "CONTROLLER_SERVICE",
        2 => "VOLUME_ACCESSIBILITY_CONSTRAINTS",
        3 => "GROUP_CONTROLLER_SERVICE",
        _ => "UNKNOWN",
    }
}

/// Look up the ledger row for a served RPC.
pub fn rpc_row(service: &str, rpc: &str) -> Option<&'static RpcCapability> {
    RPC_LEDGER
        .iter()
        .find(|entry| entry.service == service && entry.rpc == rpc)
}

/// The single UNIMPLEMENTED constructor for refused RPCs: the status message
/// is the ledger reason, so a client (or the gate) can map a refusal back to
/// the inventory row instead of digging through source.
pub fn unimplemented_rpc(service: &str, rpc: &str) -> Status {
    match rpc_row(service, rpc) {
        Some(entry) => Status::unimplemented(format!("dtfs-csi {rpc}: {}", entry.reason)),
        None => Status::unimplemented(format!(
            "dtfs-csi {service}.{rpc} is not part of the driver's declared capability ledger"
        )),
    }
}

/// The machine-readable capability document emitted by
/// `dtfs-csi --print-capabilities`. Deterministic: no timestamps, stable row
/// order, so the gate can diff two runs byte-for-byte.
pub fn manifest() -> Value {
    let rows: Vec<Value> = RPC_LEDGER
        .iter()
        .map(|entry| {
            json!({
                "service": entry.service,
                "rpc": entry.rpc,
                "verdict": entry.verdict.as_str(),
                "declared": entry.verdict == Verdict::Supported,
                "capabilities": entry.capabilities,
                "reason": entry.reason,
            })
        })
        .collect();
    let controller: Vec<Value> = CONTROLLER_RPC_CAPABILITIES
        .iter()
        .map(|value| json!({"rpc": value, "name": controller_capability_name(*value)}))
        .collect();
    let node: Vec<Value> = NODE_RPC_CAPABILITIES
        .iter()
        .map(|value| json!({"rpc": value, "name": node_capability_name(*value)}))
        .collect();
    let plugin: Vec<Value> = PLUGIN_SERVICE_CAPABILITIES
        .iter()
        .map(|value| json!({"type": value, "name": plugin_service_name(*value)}))
        .collect();
    let unserved: Vec<Value> = UNSERVED_SERVICES
        .iter()
        .map(|service| {
            json!({
                "service": service.service,
                "verdict": "unserved",
                "rpcs": service.rpcs,
                "reason": service.reason,
            })
        })
        .collect();
    json!({
        "schema": "dtfs-csi.capabilities/v1",
        "plugin": DRIVER_NAME,
        "vendor_version": env!("CARGO_PKG_VERSION"),
        "csi_spec": CSI_SPEC,
        "plugin_capabilities": plugin,
        "controller_capabilities": controller,
        "node_capabilities": node,
        "unserved_services": unserved,
        "ready_to_use_rule": READY_TO_USE_RULE,
        "rpcs": rows,
    })
}

pub fn manifest_json_pretty() -> String {
    let mut text = serde_json::to_string_pretty(&manifest())
        .expect("capability manifest is a plain JSON document");
    text.push('\n');
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse the vendored proto into (service, rpc) pairs so the ledger can
    /// never silently omit an RPC after a proto upgrade. RPC bodies also close
    /// with `}` lines, so a service block ends only at the next top-level
    /// `message`/`enum`/`extend`/`service` declaration, not at any brace.
    fn proto_rpcs() -> Vec<(String, String)> {
        let proto = include_str!("../proto/csi.proto");
        let mut out = Vec::new();
        let mut service: Option<String> = None;
        for line in proto.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("service ") {
                service = Some(rest.trim_end_matches('{').trim().to_owned());
            } else if line.starts_with("message ")
                || line.starts_with("enum ")
                || line.starts_with("extend ")
            {
                service = None;
            } else if let Some(rest) = line.strip_prefix("rpc ") {
                let name = rest
                    .split(|c: char| c == '(' || c.is_whitespace())
                    .next()
                    .unwrap_or_default()
                    .to_owned();
                if let Some(service) = &service {
                    out.push((service.clone(), name));
                }
            }
        }
        out
    }

    #[test]
    fn ledger_covers_every_proto_rpc() {
        let proto = proto_rpcs();
        assert!(
            proto.len() >= 29,
            "proto parse produced {} rpcs",
            proto.len()
        );
        for (service, rpc) in &proto {
            let covered = rpc_row(service, rpc).is_some()
                || UNSERVED_SERVICES.iter().any(|unserved| {
                    unserved.service == service && unserved.rpcs.contains(&rpc.as_str())
                });
            assert!(
                covered,
                "csi.proto RPC {service}.{rpc} is not classified by the capability ledger"
            );
        }
    }
    #[test]
    fn ledger_has_no_duplicates_and_every_row_has_a_reason() {
        let mut seen = std::collections::BTreeSet::new();
        for entry in RPC_LEDGER {
            assert!(
                seen.insert((entry.service, entry.rpc)),
                "duplicate ledger row {}.{}",
                entry.service,
                entry.rpc
            );
            assert!(
                !entry.reason.trim().is_empty(),
                "{}.{} has no reason",
                entry.service,
                entry.rpc
            );
        }
    }

    #[test]
    fn advertised_capabilities_and_supported_rows_are_bijective() {
        // Every advertised value is covered by at least one supported row.
        for value in CONTROLLER_RPC_CAPABILITIES {
            assert!(
                RPC_LEDGER.iter().any(|entry| entry.service == "Controller"
                    && entry.verdict == Verdict::Supported
                    && entry.capabilities.contains(value)),
                "advertised controller capability {value} has no supported RPC row"
            );
        }
        for value in NODE_RPC_CAPABILITIES {
            assert!(
                RPC_LEDGER.iter().any(|entry| entry.service == "Node"
                    && entry.verdict == Verdict::Supported
                    && entry.capabilities.contains(value)),
                "advertised node capability {value} has no supported RPC row"
            );
        }
        for entry in RPC_LEDGER {
            if entry.verdict != Verdict::Supported {
                assert!(
                    entry.capabilities.is_empty(),
                    "{} is {} but names capabilities {:?}",
                    entry.rpc,
                    entry.verdict.as_str(),
                    entry.capabilities
                );
            }
            for value in entry.capabilities {
                let advertised = match entry.service {
                    "Controller" => CONTROLLER_RPC_CAPABILITIES.contains(value),
                    "Node" => NODE_RPC_CAPABILITIES.contains(value),
                    other => panic!("{} cannot carry a capability on {other}", entry.rpc),
                };
                assert!(advertised, "{} names unadvertised {value}", entry.rpc);
            }
        }
    }

    #[test]
    fn every_declared_rpc_has_a_refusal_or_a_handler() {
        // The three advertised sets are exactly what the handlers return;
        // a supported row outside every advertised capability is a mandatory
        // service RPC and must belong to one of the fixed mandatory lists.
        let mandatory = [
            ("Identity", "GetPluginInfo"),
            ("Identity", "GetPluginCapabilities"),
            ("Identity", "Probe"),
            ("Controller", "ValidateVolumeCapabilities"),
            ("Controller", "ControllerGetCapabilities"),
            ("Node", "NodePublishVolume"),
            ("Node", "NodeUnpublishVolume"),
            ("Node", "NodeGetCapabilities"),
            ("Node", "NodeGetInfo"),
        ];
        for entry in RPC_LEDGER {
            if entry.verdict == Verdict::Supported && entry.capabilities.is_empty() {
                assert!(
                    mandatory.contains(&(entry.service, entry.rpc)),
                    "{} is declared supported without a capability or a mandatory entry",
                    entry.rpc
                );
            }
        }
        assert_eq!(RPC_LEDGER.len(), 25, "3 Identity + 14 Controller + 8 Node");
        assert_eq!(
            RPC_LEDGER
                .iter()
                .filter(|entry| entry.service == "Controller")
                .count(),
            14
        );
        assert_eq!(
            RPC_LEDGER
                .iter()
                .filter(|entry| entry.service == "Node")
                .count(),
            8
        );
    }

    #[test]
    fn manifest_json_shape_is_stable_and_machine_readable() {
        let manifest = manifest();
        assert_eq!(manifest["schema"], "dtfs-csi.capabilities/v1");
        assert_eq!(manifest["plugin"], DRIVER_NAME);
        assert_eq!(manifest["csi_spec"], CSI_SPEC);
        assert_eq!(
            manifest["plugin_capabilities"][0]["name"],
            "CONTROLLER_SERVICE"
        );
        assert_eq!(
            manifest["controller_capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|capability| capability["rpc"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![1, 3, 4, 5, 6, 7, 9]
        );
        assert_eq!(
            manifest["node_capabilities"]
                .as_array()
                .unwrap()
                .iter()
                .map(|capability| capability["rpc"].as_i64().unwrap())
                .collect::<Vec<_>>(),
            vec![1, 2, 6]
        );
        let rpcs = manifest["rpcs"].as_array().unwrap();
        assert_eq!(rpcs.len(), 25);
        for row in rpcs {
            let verdict = row["verdict"].as_str().unwrap();
            assert!(
                ["supported", "not-applicable", "not-advertised"].contains(&verdict),
                "unexpected verdict {verdict}"
            );
            assert!(row["reason"].as_str().is_some_and(|r| !r.is_empty()));
            assert_eq!(row["declared"].as_bool().unwrap(), verdict == "supported");
            assert!(row["capabilities"].is_array());
        }
        // CreateVolume realizes both CREATE_DELETE_VOLUME and CLONE_VOLUME.
        let create = rpcs
            .iter()
            .find(|row| row["rpc"] == "CreateVolume")
            .unwrap();
        assert_eq!(
            create["capabilities"].as_array().unwrap(),
            &vec![json!(1), json!(7)]
        );
        assert!(manifest["unserved_services"]
            .as_array()
            .unwrap()
            .iter()
            .any(|service| service["service"] == "GroupController"));
        // Deterministic output: two renders are byte-identical.
        assert_eq!(manifest_json_pretty(), manifest_json_pretty());
        // The serialized document round-trips as plain JSON.
        let parsed: Value = serde_json::from_str(&manifest_json_pretty()).unwrap();
        assert_eq!(parsed["rpcs"].as_array().unwrap().len(), 25);
    }

    #[test]
    fn unimplemented_rpc_messages_carry_the_ledger_reason() {
        let status = unimplemented_rpc("Controller", "ControllerPublishVolume");
        assert_eq!(status.code(), tonic::Code::Unimplemented);
        assert!(
            status.message().contains("attachRequired=false"),
            "{status:?}"
        );
        let status = unimplemented_rpc("Node", "NodeExpandVolume");
        assert!(status.message().contains("node_expansion_required=false"));
        let unknown = unimplemented_rpc("Controller", "NoSuchRpc");
        assert_eq!(unknown.code(), tonic::Code::Unimplemented);
    }
}
