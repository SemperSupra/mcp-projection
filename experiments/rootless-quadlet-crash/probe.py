#!/usr/bin/env python3
"""Public-synthetic G5: transfer the disposable gateway to a rootless
Quadlet user service, inject one container SIGKILL, verify native automatic
recovery and actual joined MCP calls, then stop and remove it.
No host reboot, persistent host admission, or provider activation.
"""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import socket
import subprocess as sp
import sys
import tempfile
import time

OUT = Path(sys.argv[1]).resolve()
HELPER = Path(sys.argv[2]).resolve()
ISSUER = Path(sys.argv[3]).resolve()
OUT.mkdir(parents=True, exist_ok=True)
RECEIPT = {"schema": "quadlet-gateway-crash-recovery/1",
           "source": os.getenv("GITHUB_SHA"), "run": os.getenv("GITHUB_RUN_ID"),
           "cell_sha256": hashlib.sha256(HELPER.read_bytes()).hexdigest(),
           "scope": "disposable rootless gateway process crash and automatic recovery",
           "checks": [], "all_pass": False}

def save():
    (OUT / "receipt.json").write_text(json.dumps(RECEIPT, indent=2) + "\n")

def ck(name, result):
    RECEIPT["checks"].append({"name": name, "pass": bool(result)})
    save()
    print(name, "PASS" if result else "FAIL", flush=True)
    if not result:
        raise RuntimeError(name)

def cmd(*args, timeout=90):
    return sp.run(args, check=True, capture_output=True, text=True,
                  timeout=timeout).stdout.strip()

def sysctl(*args):
    return cmd("systemctl", "--user", *args)

def inspect(name):
    return json.loads(cmd("podman", "inspect", name))[0]

def endpoint_ready(cell, state, token):
    p = {"protocolVersion": "2025-06-18", "capabilities": {},
         "clientInfo": {"name": "quadlet-ready", "version": "1"}}
    for _ in range(25):
        try:
            denied, _, _ = cell.invoke(state, "initialize", 1, None, p)
            allowed, result, _ = cell.invoke(state, "initialize", 2, token, p)
            if denied in (401, 403) and allowed == 200 and result.get("result"):
                return True
        except (OSError, ValueError):
            pass
        time.sleep(0.5)
    return False

def check_gateway(name, state, original, tag):
    obj = inspect(name)
    cfg = obj["HostConfig"]
    mounts = obj.get("Mounts", [])
    ck(tag + "_same_image_owned", obj["Image"] == original["Image"] and
       obj["Config"]["Labels"].get("toolbelt.fixture") == state["prefix"])
    ck(tag + "_rootless_security", cfg["Privileged"] is False and
       cfg["ReadonlyRootfs"] is True and cfg["NetworkMode"] != "host")
    ck(tag + "_only_expected_binds",
       {m["Destination"] for m in mounts if m.get("Type") == "bind"} ==
       {"/config.yaml", "/keys/jwks.json"} and
       all("sock" not in str(m.get("Source", "")).lower() for m in mounts))
    ck(tag + "_configured_ceilings",
       all(cfg.get(k) == original["HostConfig"].get(k)
           for k in ("Memory", "PidsLimit", "CpuQuota", "CpuPeriod")))
    bindings = obj["NetworkSettings"]["Ports"].get("39200/tcp")
    ck(tag + "_loopback_only", isinstance(bindings, list) and len(bindings) == 1
       and bindings[0]["HostIp"] == "127.0.0.1"
       and str(bindings[0]["HostPort"]) == str(state["port"]))
    return obj["Id"]

def main():
    if (os.getenv("GITHUB_ACTIONS"), os.getenv("RUNNER_ENVIRONMENT"),
        os.getenv("GITHUB_REPOSITORY")) != (
            "true", "github-hosted", "SemperSupra/mcp-projection"):
        raise RuntimeError("designated public hosted CI only")
    info = json.loads(cmd("podman", "info", "--format", "json"))
    host = info["host"]
    RECEIPT["engine"] = {"version": info.get("version", {}),
                         "rootless": host["security"]["rootless"],
                         "cgroup_version": host["cgroupVersion"]}
    ck("rootless_cgroup_v2", os.getuid() != 0 and
       host["security"]["rootless"] is True and str(host["cgroupVersion"]) == "v2")
    # Discover an actual native manager; do not simulate systemctl or enable linger.
    sysctl("show-environment")
    ck("user_systemd_reachable", True)
    spec = importlib.util.spec_from_file_location("qualified_cell", HELPER)
    cell = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cell)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="quadlet-gateway-") as directory:
        root = Path(directory) / "lease"
        unit_path = None
        unit = None
        state = None
        try:
            cell.start(root, "podman", ISSUER, port, 900)
            state = cell.state(root)
            prefix = state["prefix"]
            gateway, fixture = prefix + "-gateway", prefix + "-fixture"
            original = inspect(gateway)
            fixture_id = inspect(fixture)["Id"]
            ck("owned_gateway_before_transfer",
               original["Config"]["Labels"].get("toolbelt.fixture") == prefix)
            cmd("podman", "rm", "-f", gateway)
            ck("old_gateway_removed", gateway not in cell.cleanup_inventory(state))
            config = Path(os.environ.get("XDG_CONFIG_HOME",
                                         str(Path.home() / ".config")))
            qdir = config / "containers" / "systemd"
            qdir.mkdir(parents=True, exist_ok=True)
            unit = gateway + ".service"
            path = qdir / (gateway + ".container")
            ck("no_existing_unit", not path.exists() and
               unit not in sysctl("list-unit-files", "--no-legend", "--no-pager"))
            # v4.9.3 native Quadlet keys; only ceilings require PodmanArgs.
            text = f"""[Unit]
Description=Disposable synthetic MCP gateway crash recovery
StartLimitIntervalSec=60
StartLimitBurst=3

[Container]
Image={cell.IMAGE}
ContainerName={gateway}
Pull=never
Label=toolbelt.fixture={prefix}
Network={prefix}
PublishPort=127.0.0.1:{port}:39200
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
Volume={root}/config.yaml:/config.yaml:ro
Volume={root}/jwks.json:/keys/jwks.json:ro
PodmanArgs=--memory=256m --cpus=1 --pids-limit=64
Exec=-f /config.yaml

[Service]
Restart=on-failure
RestartSec=2
TimeoutStartSec=90
TimeoutStopSec=30
"""
            with path.open("x") as stream:
                unit_path = path
                stream.write(text)
            RECEIPT["unit_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
            sysctl("daemon-reload")
            generated = sysctl("show", unit, "--property=FragmentPath", "--value")
            ck("native_generated_service", bool(generated) and
               "generator" in generated and Path(generated).is_file())
            sysctl("start", unit)
            ck("first_service_active", sysctl("is-active", unit) == "active")
            first_id = check_gateway(gateway, state, original, "first")
            ck("first_new_native_container", first_id != original["Id"])
            token = (root / "token-alpha.txt").read_text()
            ck("first_authenticated_ready", endpoint_ready(cell, state, token))
            before = int(sysctl("show", unit, "--property=NRestarts", "--value"))
            prior_invocation = sysctl("show", unit, "--property=InvocationID", "--value")
            ck("no_prior_automatic_restarts", before == 0 and bool(prior_invocation))
            ck("restart_policy_active",
               sysctl("show", unit, "--property=Restart", "--value") == "on-failure"
               and sysctl("show", unit, "--property=StartLimitBurst", "--value") == "3")
            # Signal only the exact disposable owned container, not the host
            # or systemd manager. No systemctl start/restart after injection.
            ck("exact_pre_fault_identity",
               inspect(gateway)["Id"] == first_id and
               inspect(gateway)["Config"]["Labels"].get("toolbelt.fixture") == prefix)
            begin = time.monotonic()
            cmd("podman", "kill", "--signal", "KILL", first_id)
            ck("single_native_fault_injected", True)
            recovered = False
            observed_restarts = before
            while time.monotonic() - begin < 55:
                observed_restarts = int(sysctl("show", unit, "--property=NRestarts", "--value"))
                if observed_restarts > before + 1:
                    break
                active = sysctl("show", unit, "--property=ActiveState", "--value")
                if observed_restarts == before + 1 and active == "active":
                    try:
                        recovered = inspect(gateway)["Id"] != first_id
                    except sp.CalledProcessError:
                        recovered = False
                    if recovered:
                        break
                time.sleep(0.25)
            RECEIPT["fault"] = {"signal": "SIGKILL", "before_restarts": before,
                                "after_restarts": observed_restarts,
                                "recovery_observation_seconds": round(time.monotonic() - begin, 3)}
            ck("automatic_recovery_exactly_once", recovered and observed_restarts == before + 1)
            ck("new_service_invocation", bool(prior_invocation) and
               sysctl("show", unit, "--property=InvocationID", "--value") != prior_invocation)
            second_id = check_gateway(gateway, state, original, "restart")
            ck("restart_new_gateway_same_upstream", second_id != first_id and
               inspect(fixture)["Id"] == fixture_id)
            ck("restart_authenticated_ready", endpoint_ready(cell, state, token))
            cell.probe(root)
            checks = json.loads((root / "probe.json").read_text())["checks"]
            ck("post_restart_joined_native_probe", len(checks) == 15 and
               all(x["pass"] is True for x in checks))
            (OUT / "probe.json").write_bytes((root / "probe.json").read_bytes())
            (OUT / "native.jsonl").write_bytes((root / "native.jsonl").read_bytes())
            # A transient recovery is not a pass if the unit crashes again
            # during the real post-fault MCP workload.
            ck("stable_recovery_through_workload",
               int(sysctl("show", unit, "--property=NRestarts", "--value")) == before + 1
               and inspect(gateway)["Id"] == second_id
               and sysctl("show", unit, "--property=ActiveState", "--value") == "active")
            sysctl("stop", unit)
            time.sleep(4)
            ck("operator_stop_stays_stopped",
               sysctl("show", unit, "--property=ActiveState", "--value") == "inactive"
               and gateway not in cell.cleanup_inventory(state))
        finally:
            # Remove only our uniquely created unit. Always attempt fixture cleanup.
            try:
                if unit_path is not None:
                    try:
                        sysctl("stop", unit)
                    finally:
                        unit_path.unlink()
                        sysctl("daemon-reload")
                    ck("generated_unit_removed",
                       unit not in sysctl("list-unit-files", "--no-legend", "--no-pager"))
            finally:
                if (root / "cell.json").exists():
                    cell.stop(root)
                    cleanup = json.loads((root / "cleanup.json").read_text())
                    (OUT / "cleanup.json").write_text(json.dumps(cleanup) + "\n")
                    ck("owned_resources_and_credentials_removed",
                       cleanup["engine_ready"] is True and
                       cleanup["fixture_credentials_removed"] is True and
                       all(v is True for v in cleanup["absent"].values()))
                with socket.socket() as sock:
                    sock.settimeout(1)
                    ck("listener_closed", sock.connect_ex(("127.0.0.1", port)) != 0)
    RECEIPT["all_pass"] = True
    save()

if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        RECEIPT["failure_class"] = type(exc).__name__
        save()
        print(type(exc).__name__, file=sys.stderr)
        sys.exit(1)
