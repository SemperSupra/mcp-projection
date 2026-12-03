#!/usr/bin/env python3
"""Public-synthetic integration verifier. Host-native official tunnel dev proxy,
rootless Podman cell; not a hosted tunnel or a containerized tunnel-client."""
import hashlib
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import time

root, binary, port, out = Path(sys.argv[1]), Path(sys.argv[2]), int(sys.argv[3]), Path(sys.argv[4])
receipt = {"schema": "official-tunnel-rootless-integration/1",
           "source": os.getenv("GITHUB_SHA"), "run": os.getenv("GITHUB_RUN_ID"),
           "scope": "host-native official dev proxy, rootless Podman synthetic upstreams",
           "checks": [], "all_pass": False}

def save():
    (out / "integration.json").write_text(json.dumps(receipt, indent=2) + "\n")
def ck(name, result):
    receipt["checks"].append({"name": name, "pass": bool(result)})
    save()
    print(name, "PASS" if result else "FAIL", flush=True)
    if not result:
        raise RuntimeError(name)
def load(name):
    return json.loads((root / name).read_text())
def podman(*args):
    return sp.run(["podman", *args], check=True, text=True, capture_output=True, timeout=30).stdout
def rows(name):
    return [json.loads(x) for x in (root / name).read_text().splitlines()]

def main():
    ck("designated_public_runner", os.getenv("GITHUB_ACTIONS") == "true"
       and os.getenv("RUNNER_ENVIRONMENT") == "github-hosted"
       and os.getenv("GITHUB_REPOSITORY") == "SemperSupra/mcp-projection")
    info = json.loads(podman("info", "--format", "json"))
    host = info["host"]
    receipt["engine"] = {"version": info["version"], "rootless": host["security"]["rootless"],
                         "cgroup_version": host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2", os.getuid() != 0
       and host["security"]["rootless"] is True and host["cgroupVersion"] == "v2")
    state, activation, probe, cleanup = (load(n) for n in
        ("cell.json", "activation.json", "probe.json", "cleanup.json"))
    ck("actual_podman_cell", state["engine"] == "podman" and state["port"] == port)
    ck("exact_checkout_and_run", all(d["source"] == receipt["source"]
       and d["run"] == receipt["run"] for d in (activation, probe)))
    ck("native_binary_digest", activation["native_client_sha256"] ==
       hashlib.sha256(binary.read_bytes()).hexdigest())
    ck("local_only_no_hosted_claim", activation["mode"] == "qualify-local"
       and activation["hosted_tunnel"] is False
       and activation["chatgpt_direct_verified"] is False)
    names = {"fixture_started", "loopback_url_regression",
             "native_runtime_ready_and_poll_observed", "official_local_go_backend",
             "native_tunnel_path_fixture_probe"}
    checks = activation["checks"]
    ck("native_activation_checks", len(checks) == len(names)
       and {x["name"] for x in checks} == names and all(x["pass"] is True for x in checks))
    ck("actual_joined_mcp_probe", len(probe["checks"]) == 15
       and all(x["pass"] is True for x in probe["checks"]))
    native, final = rows("native.jsonl"), rows("native-final.jsonl")
    ck("native_witness_matches_final", native == final and len(native) == 6
       and all(x["ok"] is True for x in native)
       and len({x["instance"] for x in native}) == 1
       and len({x["nonce"] for x in native}) == 1
       and sum(x.get("replay") is True for x in native) == 2)
    ck("activation_cleanup", activation["tunnel_process_stopped"] is True
       and activation["fixture_cleanup_verified"] is True
       and activation["profile_cleanup_verified"] is True
       and not activation["cleanup_errors"] and "failure_class" not in activation)
    ck("cell_cleanup", cleanup["engine_ready"] is True
       and cleanup["fixture_credentials_removed"] is True
       and cleanup["absent"] == {"gateway": True, "fixture": True, "network": True})
    prefix = state["prefix"]
    names = set(podman("ps", "-a", "--format", "{{.Names}}").splitlines())
    networks = set(podman("network", "ls", "--format", "{{.Name}}").splitlines())
    ck("independent_native_inventory", not {prefix+"-gateway", prefix+"-fixture"} & names
       and prefix not in networks)
    ck("no_lease_credential_files", not any(root.glob("token-*.txt"))
       and all(not (root / n).exists() for n in ("private.pem", "auth-header",
               "local-control.key", "activation-profile.yaml", "activation-health.url",
               "proxy-info.json", "tunnel.yaml")))
    with socket.socket() as sock:
        sock.settimeout(1)
        ck("gateway_listener_closed", sock.connect_ex(("127.0.0.1", port)) != 0)
    receipt["all_pass"] = True
    save()

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        save()
        print(type(exc).__name__, file=sys.stderr)
        sys.exit(1)
