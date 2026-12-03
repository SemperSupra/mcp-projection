#!/usr/bin/env python3
"""Public synthetic G5: transfer all three owned resources to native user
Quadlet units, qualify two complete planned lifecycles within one lease.
Podman 4.9 network units do not remove the network on stop; explicit owned
network removal is necessary. No boot/linger, provider or persistent soak."""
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
RECEIPT = {"schema": "quadlet-stack-lifecycle/1",
           "source": os.getenv("GITHUB_SHA"), "run": os.getenv("GITHUB_RUN_ID"),
           "cell_sha256": hashlib.sha256(HELPER.read_bytes()).hexdigest(),
           "scope": "disposable rootless three-unit stack planned lifecycle",
           "checks": [], "cycles": [], "all_pass": False}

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


def native_network(prefix):
    return json.loads(cmd("podman", "network", "inspect", prefix))[0]

def verify_owner(obj, prefix):
    return obj["Config"]["Labels"].get("toolbelt.fixture") == prefix

def remove_network(cell, state):
    prefix = state["prefix"]
    inventory = cell.cleanup_inventory(state, network=True)
    if inventory is None:
        raise RuntimeError("network inventory unknown")
    if prefix in inventory:
        if native_network(prefix)["labels"].get("toolbelt.fixture") != prefix:
            raise RuntimeError("unowned network")
        cmd("podman", "network", "rm", prefix)
    return prefix not in cell.cleanup_inventory(state, network=True)

def generated(unit):
    fragment = sysctl("show", unit, "--property=FragmentPath", "--value")
    return bool(fragment) and "generator" in fragment and Path(fragment).is_file()

def dependency(unit, target):
    return all(target in sysctl("show", unit, "--property=" + key, "--value").split()
               for key in ("Requires", "After"))

def fixture_ready(fixture):
    for _ in range(90):
        q = sp.run(["podman", "exec", fixture, "python3", "-c",
                    "import json;from pathlib import Path;p=Path('/evidence/receipt.json');d=json.loads(p.read_text());assert any(x.get('name')=='direct_fixture_ready' and x.get('pass') for x in d['checks'])"],
                   capture_output=True, timeout=5)
        if q.returncode == 0:
            return True
        time.sleep(0.5)
    return False

def verify_fixture(name, state, original, tag):
    obj = inspect(name)
    cfg = obj["HostConfig"]
    ck(tag + "_fixture_image_owned", obj["Image"] == original["Image"]
       and verify_owner(obj, state["prefix"]))
    ck(tag + "_fixture_security", cfg["Privileged"] is False
       and cfg["NetworkMode"] != "host"
       and not any(m.get("Type") == "bind" for m in obj.get("Mounts", [])))
    ck(tag + "_fixture_configured_ceilings",
       all(cfg.get(k) == original["HostConfig"].get(k)
           for k in ("Memory", "PidsLimit", "CpuQuota", "CpuPeriod")))
    ck(tag + "_fixture_not_host_published",
       not any(obj["NetworkSettings"].get("Ports", {}).values()))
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
    sysctl("show-environment")
    ck("user_systemd_reachable", True)
    spec = importlib.util.spec_from_file_location("qualified_cell", HELPER)
    cell = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cell)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="quadlet-stack-") as directory:
        root = Path(directory) / "lease"
        written = []
        owned_units = []
        try:
            # Reuse the exact qualified material/issuer path. The temporary
            # CLI bootstrap is removed before the managed stack is started.
            cell.start(root, "podman", ISSUER, port, 1200)
            state = cell.state(root)
            prefix = state["prefix"]
            gateway, fixture = prefix + "-gateway", prefix + "-fixture"
            gun, fun, nun = gateway + ".service", fixture + ".service", prefix + "-network.service"
            original_g, original_f = inspect(gateway), inspect(fixture)
            ck("bootstrap_resources_owned", verify_owner(original_g, prefix)
               and verify_owner(original_f, prefix)
               and native_network(prefix)["labels"].get("toolbelt.fixture") == prefix)
            for name in (gateway, fixture):
                cmd("podman", "rm", "-f", name)
            ck("bootstrap_containers_removed",
               not {gateway, fixture} & cell.cleanup_inventory(state))
            ck("bootstrap_network_removed", remove_network(cell, state))
            config = Path(os.environ.get("XDG_CONFIG_HOME",
                                         str(Path.home() / ".config")))
            qdir = config / "containers" / "systemd"
            qdir.mkdir(parents=True, exist_ok=True)
            docs = [
                (prefix + ".network", nun, f"""[Network]
NetworkName={prefix}
Label=toolbelt.fixture={prefix}
"""),
                (fixture + ".container", fun, f"""[Container]
Image=localhost/{cell.FIXTURE}
ContainerName={fixture}
Pull=never
Label=toolbelt.fixture={prefix}
Network={prefix}.network
RunInit=true
NoNewPrivileges=true
Environment=DIRECT_FIXTURE_TTL=1200
PodmanArgs=--network-alias=fixture --memory=768m --cpus=1 --pids-limit=128

[Service]
Restart=no
TimeoutStartSec=90
TimeoutStopSec=30
"""),
                (gateway + ".container", gun, f"""[Unit]
Requires={fun}
After={fun}

[Container]
Image={cell.IMAGE}
ContainerName={gateway}
Pull=never
Label=toolbelt.fixture={prefix}
Network={prefix}.network
PublishPort=127.0.0.1:{port}:39200
ReadOnly=true
DropCapability=ALL
NoNewPrivileges=true
Volume={root}/config.yaml:/config.yaml:ro
Volume={root}/jwks.json:/keys/jwks.json:ro
PodmanArgs=--memory=256m --cpus=1 --pids-limit=64
Exec=-f /config.yaml

[Service]
Restart=no
TimeoutStartSec=90
TimeoutStopSec=30
""")]
            listing = sysctl("list-unit-files", "--no-legend", "--no-pager")
            ck("no_preexisting_units", all(not (qdir / name).exists()
               and unit not in listing for name, unit, _ in docs))
            RECEIPT["units"] = {}
            for name, unit, content in docs:
                path = qdir / name
                with path.open("x") as stream:
                    written.append(path)
                    owned_units.append(unit)
                    stream.write(content)
                RECEIPT["units"][unit.rsplit("-", 1)[-1]] = hashlib.sha256(path.read_bytes()).hexdigest()
            sysctl("daemon-reload")
            ck("three_native_generated_units", all(generated(u) for u in (gun, fun, nun)))
            ck("generated_dependency_edges",
               dependency(gun, fun) and dependency(gun, nun) and dependency(fun, nun))
            old_g, old_f, old_instance = original_g["Id"], original_f["Id"], None
            token = (root / "token-alpha.txt").read_text()
            for i in range(2):
                tag = "cycle-" + str(i+1)
                # Start only the leaf. The native generated dependencies
                # must materialize the network and upstream service.
                sysctl("start", gun)
                ck(tag + "_all_active", all(sysctl("is-active", u) == "active"
                   for u in (gun, fun, nun)))
                ck(tag + "_owned_native_network",
                   native_network(prefix)["labels"].get("toolbelt.fixture") == prefix)
                ck(tag + "_upstream_native_ready", fixture_ready(fixture))
                gid = check_gateway(gateway, state, original_g, tag)
                fid = verify_fixture(fixture, state, original_f, tag)
                ck(tag + "_both_on_owned_network",
                   all(set(inspect(n)["NetworkSettings"]["Networks"]) == {prefix}
                       for n in (gateway, fixture)))
                ck(tag + "_fresh_containers", gid != old_g and fid != old_f)
                ck(tag + "_authenticated_ready", endpoint_ready(cell, state, token))
                cell.probe(root)
                checks = json.loads((root / "probe.json").read_text())["checks"]
                ck(tag + "_joined_probe", len(checks) == 15
                   and all(x["pass"] is True for x in checks))
                rows = [json.loads(line) for line in (root / "native.jsonl").read_text().splitlines()]
                instance = rows[0]["instance"]
                ck(tag + "_native_fresh_witness",
                   len(rows) == 6 and all(x["instance"] == instance for x in rows)
                   and instance != old_instance)
                RECEIPT["cycles"].append({"tag": tag, "native_instance": instance})
                for n in ("probe.json", "native.jsonl"):
                    (OUT / (tag + "-" + n)).write_bytes((root / n).read_bytes())
                # Stop in reverse dependency order. In 4.9.3 the generated
                # network service intentionally does not delete the network.
                for unit in (gun, fun, nun):
                    sysctl("stop", unit)
                ck(tag + "_units_inactive",
                   all(sysctl("show", u, "--property=ActiveState", "--value") == "inactive"
                       for u in (gun, fun, nun)))
                ck(tag + "_containers_absent",
                   not {gateway, fixture} & cell.cleanup_inventory(state))
                ck(tag + "_owned_network_removed", remove_network(cell, state))
                with socket.socket() as sock:
                    sock.settimeout(1)
                    ck(tag + "_listener_closed", sock.connect_ex(("127.0.0.1", port)) != 0)
                old_g, old_f, old_instance = gid, fid, instance
            ck("unit_sources_unchanged",
               all(path.read_text() == content for path, (_, _, content) in zip(written, docs)))
        finally:
            # Always try each cleanup independently. Never stop or remove a
            # path/unit we did not create. No system-wide changes or linger.
            failures = []
            for unit in reversed(owned_units):
                try:
                    sysctl("stop", unit)
                except (sp.SubprocessError, OSError):
                    failures.append("stop")
            for path in written:
                try:
                    path.unlink()
                except OSError:
                    failures.append("unlink")
            if written:
                try:
                    sysctl("daemon-reload")
                    listing = sysctl("list-unit-files", "--no-legend", "--no-pager")
                    if any(u in listing for u in owned_units):
                        failures.append("generated_unit_present")
                except (sp.SubprocessError, OSError):
                    failures.append("reload")
            if (root / "cell.json").exists():
                cell.stop(root)
                cleanup = json.loads((root / "cleanup.json").read_text())
                (OUT / "cleanup.json").write_text(json.dumps(cleanup) + "\n")
                ck("owned_resources_and_credentials_removed",
                   cleanup["engine_ready"] is True and
                   cleanup["fixture_credentials_removed"] is True and
                   all(v is True for v in cleanup["absent"].values()))
            ck("owned_units_removed", not failures and all(not p.exists() for p in written))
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
