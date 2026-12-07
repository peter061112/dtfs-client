#!/usr/bin/env python3
"""Live, read-only Spot/Dedicated/ABI gate. Never trusts caller-supplied evidence JSON."""
import argparse
import json
import logging
import os
from pathlib import Path
import platform
import re
import signal
import subprocess
import sys
import time

CLUSTER = os.environ.get("DTFS_CCE_CLUSTER", "cce-example")
KERNEL = "5.15.0-181-generic"
KCI = "/usr/local/bin/kci"
DEDICATED = "dtfs.io/dedicated"
ROLE = "dtfs.io/role"
# 2026-11-10 user authorization: the prepaid dedicated reuse node is granted
# for ALL kernel client development and acceptance, superseding the earlier
# spot-only rule. The reuse profile pins the exact instance and group; every
# live identity check (machine-id, providerID, kernel, workload isolation,
# frozen cloud identity, fresh re-read, deadline) still applies.
DEDICATED_REUSE_INSTANCE = os.environ.get("DTFS_REUSE_INSTANCE", "i-example")
DEDICATED_REUSE_GROUP = os.environ.get("DTFS_REUSE_GROUP", "cce-ig-example")
DEDICATED_REUSE_AUTHORIZATION = "user-2026-11-10"


class Refused(RuntimeError):
    pass


def need(condition, code):
    if not condition:
        raise Refused(code)


def kci(arguments):
    result = subprocess.run([KCI, *arguments, "-o", "json"], capture_output=True,
                            text=True, timeout=5, check=False)
    need(result.returncode == 0, "KUBERNETES_READ_FAILED")
    need(len(result.stdout) <= 16 * 1024 * 1024, "KUBERNETES_RESPONSE_LIMIT")
    return json.loads(result.stdout)


def api(client, path, params=None):
    # Fixed HTTPS endpoints and the normal SDK request signer; no shell/API plugin overrides.
    response = client._send_request(b"GET", path.encode(), prefix=b"", params=params)
    need(len(response.raw_data) <= 16 * 1024 * 1024, "CLOUD_RESPONSE_LIMIT")
    return json.loads(response.raw_data)


def dtfs_identity(labels, taints):
    """Return the accepted dedicated profile name, or None."""
    if labels.get(DEDICATED) != "true":
        return None
    taints_ok = {t.get("value") for t in taints
                 if t.get("key") == "dedicated" and t.get("effect") == "NoSchedule"}
    if labels.get(ROLE) == "kernel-client" and "dtfs-kernel" in taints_ok:
        return "spot-kernel-client"
    if labels.get(ROLE) == "development" and "dtfs-dev" in taints_ok:
        return "dedicated-reuse"
    return None


def normalize_machine(value):
    return value.strip().lower().replace("-", "")


def verify(node_name, operation, module=None):
    started = time.time()
    need(platform.system() == "Linux" and platform.machine() == "x86_64", "PLATFORM_MISMATCH")
    need(platform.release() == KERNEL, "TARGET_KERNEL_MISMATCH")
    node = kci(["get", "node", node_name])
    meta, spec, status = node["metadata"], node["spec"], node["status"]
    labels = meta.get("labels", {})
    need(labels.get("cluster-id") == CLUSTER, "CLUSTER_MISMATCH")
    profile = dtfs_identity(labels, spec.get("taints", []))
    need(profile is not None, "NOT_DTFS_DEDICATED_KERNEL_NODE")
    need(normalize_machine(status.get("nodeInfo", {}).get("machineID", "")) ==
         normalize_machine(Path("/etc/machine-id").read_text()), "PHYSICAL_NODE_MISMATCH")
    need(status.get("nodeInfo", {}).get("kernelVersion") == KERNEL, "NODE_KERNEL_MISMATCH")
    provider = spec.get("providerID", "")
    need(re.fullmatch(r"cce://i-[A-Za-z0-9]+", provider) is not None, "PROVIDER_ID_INVALID")
    instance_id = provider.split("://", 1)[1]
    group_id = labels.get("instance-group-id", "")
    need(re.fullmatch(r"cce-ig-[a-z0-9]+", group_id) is not None, "GROUP_ID_INVALID")
    if profile == "dedicated-reuse":
        need(instance_id == DEDICATED_REUSE_INSTANCE and group_id == DEDICATED_REUSE_GROUP,
             "REUSE_NODE_NOT_AUTHORIZED")
    pods = kci(["get", "pods", "--all-namespaces", "--field-selector", "spec.nodeName=" + node_name])
    for pod in pods.get("items", []):
        if pod.get("status", {}).get("phase") in ("Succeeded", "Failed"):
            continue
        namespace = pod["metadata"].get("namespace")
        name = pod["metadata"].get("name", "")
        if (profile == "dedicated-reuse" and
                ((namespace == "loki" and name.startswith("loki-alloy-")) or
                 (namespace == "ci-common" and name.startswith("node-exporter-")))):
            # Shared observability DaemonSets (Alloy log agent, node exporter)
            # run on every cluster node; tolerated by exact namespace+name only.
            continue
        need(namespace in ("kube-system", "dtfs"), "UNRELATED_WORKLOAD_PRESENT")
        if namespace == "dtfs":
            need(pod["metadata"].get("labels", {}).get("app.kubernetes.io/part-of") == "dtfs",
                 "UNRECOGNIZED_DTFS_NAMESPACE_WORKLOAD")
    ak, sk = os.environ.get("AK", ""), os.environ.get("SK", "")
    need(bool(ak) and bool(sk), "FROZEN_CLOUD_IDENTITY_UNAVAILABLE")
    logging.getLogger("baidubce").setLevel(logging.CRITICAL)
    from baidubce.auth.bce_credentials import BceCredentials
    from baidubce.bce_client_configuration import BceClientConfiguration
    from baidubce.services.bcc.bcc_client import BccClient
    from baidubce.retry.retry_policy import NoRetryPolicy

    def client(host):
        return BccClient(BceClientConfiguration(credentials=BceCredentials(ak, sk),
                         endpoint="https://" + host, connection_timeout_in_mills=3000,
                         retry_policy=NoRetryPolicy()))

    cce, bcc = client(os.environ.get("DTFS_CCE_ENDPOINT", "cce.example.invalid")), client(os.environ.get("DTFS_BCC_ENDPOINT", "bcc.example.invalid"))
    group = api(cce, f"/v2/cluster/{CLUSTER}/instancegroup/{group_id}")["instanceGroup"]["spec"]
    need(group.get("clusterID") == CLUSTER and group.get("cceInstanceGroupID") == group_id,
         "CLOUD_GROUP_IDENTITY_MISMATCH")
    templates = group.get("instanceTemplates") or [group.get("instanceTemplate")]
    if profile == "spot-kernel-client":
        need(bool(templates) and all(t and t.get("bid") is True and
             t.get("instanceChargingType") == "Postpaid" and
             dtfs_identity(t.get("labels", {}), t.get("taints", [])) for t in templates),
             "CLOUD_TEMPLATE_NOT_DEDICATED_SPOT")
    else:
        # The prepaid reuse instance predates its attach-only group; the live
        # member and BCC identity below are the binding proof, not a template.
        need(group_id == DEDICATED_REUSE_GROUP, "REUSE_GROUP_MISMATCH")
    found, seen, total = [], set(), None
    for page in range(1, 11):
        batch = api(cce, f"/v2/cluster/{CLUSTER}/instancegroup/{group_id}/instances",
                    {b"pageNo": str(page).encode(), b"pageSize": b"100"})["page"]
        count = batch.get("totalCount")
        need(isinstance(count, int) and count >= 0 and (total is None or total == count), "CLOUD_MEMBER_LIST_CHANGED")
        total = count
        members = batch.get("list") or []
        for member in members:
            identity = member["spec"].get("cceInstanceID")
            need(identity and identity not in seen, "CLOUD_MEMBER_DUPLICATE")
            seen.add(identity)
            machine = member.get("status", {}).get("machine", {})
            if machine.get("instanceID") == instance_id:
                found.append(member)
        if len(seen) == total:
            break
        need(bool(members) and len(seen) < total, "CLOUD_MEMBER_LIST_INCOMPLETE")
    need(len(seen) == total and len(found) == 1, "CLOUD_MEMBER_NOT_UNIQUE")
    member = found[0]
    native = member["spec"]
    if profile == "spot-kernel-client":
        need(native.get("clusterID") == CLUSTER and native.get("instanceGroupID") == group_id and
             native.get("bid") is True and native.get("instanceChargingType") == "Postpaid" and
             dtfs_identity(native.get("labels", {}), native.get("taints", [])), "ACTUAL_MEMBER_NOT_DEDICATED_SPOT")
    else:
        need(native.get("clusterID") == CLUSTER and native.get("instanceGroupID") == group_id and
             native.get("instanceChargingType") in ("Prepaid", "Postpaid") and
             dtfs_identity(native.get("labels", {}), native.get("taints", [])), "ACTUAL_MEMBER_NOT_AUTHORIZED_REUSE")
    instance = json.loads(bcc.get_instance(instance_id).raw_data)["instance"]
    ips = {a.get("address") for a in status.get("addresses", []) if a.get("type") == "InternalIP"}
    billing_ok = {"spot-kernel-client": "Postpaid", "dedicated-reuse": "Prepaid"}[profile]
    need(instance.get("id") == instance_id and instance.get("internalIp") in ips and
         instance.get("status") == "Running" and instance.get("paymentTiming") == billing_ok,
         "BCC_IDENTITY_OR_BILLING_MISMATCH")
    need(member.get("status", {}).get("machine", {}).get("vpcIP") == instance.get("internalIp"), "CCE_BCC_ADDRESS_MISMATCH")
    config = Path("/boot") / ("config-" + KERNEL)
    need(config.is_file() and "CONFIG_MODULES=y" in config.read_text().splitlines(), "MODULE_SUPPORT_UNVERIFIED")
    if module is not None:
        checked = subprocess.run(["/usr/sbin/modinfo", "-F", "vermagic", str(module)],
                                 capture_output=True, text=True, timeout=3, check=False)
        need(checked.returncode == 0 and checked.stdout.split()[0:1] == [KERNEL], "MODULE_ABI_MISMATCH")
    if operation == "mount":
        need(Path("/sys/module/dtfs").is_dir(), "DTFS_MODULE_NOT_LOADED")
    # Fresh identity read closes the common node-replacement race; never trust old JSON.
    fresh = kci(["get", "node", node_name])
    need(fresh["metadata"]["uid"] == meta["uid"] and fresh["spec"].get("providerID") == provider and
         dtfs_identity(fresh["metadata"].get("labels", {}), fresh["spec"].get("taints", [])) == profile,
         "NODE_CHANGED_DURING_VERIFICATION")
    need(time.time() - started <= 25, "ATTESTATION_DEADLINE")
    result = {"node_id": node_name, "node_uid": meta["uid"], "provider_id": provider,
              "cluster_id": CLUSTER, "group_id": group_id,
              "spot": profile == "spot-kernel-client", "exclusive": True,
              "profile": profile,
              "kernel": KERNEL, "verified_at": int(time.time()), "operation": operation,
              "proof_source": "live-kubernetes+cce-member+bcc", "action": "read-only"}
    if profile == "dedicated-reuse":
        result["authorization"] = DEDICATED_REUSE_AUTHORIZATION
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-name", required=True)
    parser.add_argument("--operation", choices=("check", "load", "mount", "unload"), default="check")
    parser.add_argument("--module", type=Path)
    args = parser.parse_args()
    def expired(_sig, _frame):
        raise Refused("ATTESTATION_DEADLINE")
    signal.signal(signal.SIGALRM, expired)
    signal.alarm(25)
    try:
        result = verify(args.node_name, args.operation, args.module)
    except Refused as error:
        print(json.dumps({"eligible": False, "error": str(error), "action": "read-only"}))
        return 1
    except Exception:
        # SDK exceptions may contain headers; do not print them or retry another identity.
        print(json.dumps({"eligible": False, "error": "LIVE_PROOF_UNAVAILABLE", "action": "read-only"}))
        return 1
    finally:
        signal.alarm(0)
    print(json.dumps(result, separators=(",", ":")))
    return 0


if __name__ == "__main__":
    sys.exit(main())
