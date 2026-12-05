#!/usr/bin/env python3
"""Public-synthetic integration of native stop-error isolation and idempotent recovery re-entry."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import socket
import subprocess as sp
import sys
import tempfile
import time
import urllib.parse

sys.path.insert(0, str(Path(sys.argv[4]).resolve() / "experiments/lease-render"))
import probe as prior
sys.path.insert(0, str(prior.HELPER.parent.parent / "direct-client-activation"))
import activate
import lease

OUT, ck, sysctl, cmd = prior.OUT, prior.ck, prior.sysctl, prior.cmd
cell = activate.cell
R = prior.RECEIPT
R.update(
    schema="native-stop-recovery/1",
    scope="actual native stop-error isolation and idempotent recovery re-entry",
    mode=sys.argv[7],
    arch=os.getenv("RUNNER_ARCH"),
    rep=int(sys.argv[8]),
)
PLAN = json.loads(Path(__file__).with_name("plan.json").read_text())
guard = Path(__file__).with_name("guard.py").resolve()
binary = Path(sys.argv[5]).resolve()
expected_digest = sys.argv[6]


def checked_path(p):
    p = Path(p)
    if not p.is_absolute() or p.resolve() != p or not re.fullmatch(r"/[A-Za-z0-9_./-]+", str(p)):
        raise ValueError("unsafe service argument")
    return str(p)


def port_closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) != 0


def loopback(value, paths=None, prefix=None):
    value = activate.loopback_url(value, "/")
    u = urllib.parse.urlsplit(value)
    if (paths is not None and u.path not in paths) or (prefix is not None and not u.path.startswith(prefix)):
        raise ValueError("unexpected loopback path")
    return value, u.port


def main():
    ck("planned_treatment", R["mode"] in PLAN["factors"]["fault"] and R["arch"] in PLAN["architectures"] and R["rep"] == 1)
    ck("designated_public_runner", (os.getenv("GITHUB_ACTIONS"), os.getenv("RUNNER_ENVIRONMENT"), os.getenv("GITHUB_REPOSITORY")) == ("true", "github-hosted", "SemperSupra/mcp-projection"))
    info = json.loads(cmd("podman", "info", "--format", "json"))
    host = info["host"]
    R["engine"] = {"version": info["version"], "rootless": host["security"]["rootless"], "cgroup_version": host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2", os.getuid() != 0 and host["security"]["rootless"] is True and host["cgroupVersion"] == "v2")
    sysctl("show-environment")
    ck("native_user_manager_reachable", True)
    R["native_client_sha256"] = activate.sha(binary)
    ck("exact_native_binary", R["native_client_sha256"] == expected_digest)
    ck("pinned_image_constants_match", lease.IMAGE == cell.IMAGE and lease.FIXTURE == cell.FIXTURE)
    image_g = json.loads(cmd("podman", "image", "inspect", lease.IMAGE))[0]["Id"]
    image_f = json.loads(cmd("podman", "image", "inspect", lease.FIXTURE))[0]["Id"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="managed-tunnel-") as directory:
        root = Path(directory) / "lease"
        state = None
        owned = []
        aux = []
        service = None
        service_path = None
        proxy_ports = set()
        try:
            state = lease.prepare(root, prior.ISSUER, port, PLAN["ttl_seconds"])
            prefix = state["prefix"]
            gun, fun, nun = prefix + "-gateway.service", prefix + "-fixture.service", prefix + "-network.service"
            gateway, fixture = prefix + "-gateway", prefix + "-fixture"
            ck("material_precedes_runtime", not {gateway, fixture} & cell.cleanup_inventory(state) and prefix not in cell.cleanup_inventory(state, network=True))
            cfg = Path(os.environ.get("XDG_CONFIG_HOME") or str(Path.home() / ".config"))
            qdir = cfg / "containers" / "systemd"
            qdir.mkdir(parents=True, exist_ok=True)
            userdir = cfg / "systemd" / "user"
            userdir.mkdir(parents=True, exist_ok=True)
            expiry = state["expires_at"]
            digest = hashlib.sha256((root / "cell.json").read_bytes()).hexdigest()
            R.update(deadline=expiry, state_sha256=digest)
            args = " ".join(checked_path(p) for p in (root,)) + " " + digest + " " + " ".join(checked_path(p) for p in (Path(lease.__file__).resolve(), prior.HELPER)) + " " + prefix
            interpreter = checked_path(Path(sys.executable).resolve())
            condition = f"ExecCondition={interpreter} {checked_path(guard)} check {args}\n"
            docs = []
            for name, u, content in lease.render(root, state, int(time.time())):
                if "[Service]\n" in content:
                    content = content.replace("[Service]\n", "[Service]\n" + condition, 1)
                else:
                    content += "\n[Service]\n" + condition
                docs.append((name, u, content))
            expire, timer = prefix + "-expire.service", prefix + "-expire.timer"
            service = prefix + "-tunnel.service"
            path = userdir / service
            listing = sysctl("list-unit-files", "--no-legend", "--no-pager")
            ck("no_preexisting_units", all(u not in listing for _, u, _ in docs) and all(u not in listing and not (userdir / u).exists() and not (userdir / u).is_symlink() for u in (service, expire, timer)))
            ck("quadlet_publish", lease.publish(qdir, docs, owned) == "CREATED")
            profile = root / "local-profile.yaml"
            key = root / "local-control.key"
            health = root / "health.url"
            meta = root / "proxy-info.json"
            home = root / "tunnel-home"
            home.mkdir(mode=0o700)
            with key.open("x") as f:
                f.write(secrets.token_hex(32))
            key.chmod(0o600)
            data = {
                "config_version": 1,
                "control_plane": {"base_url": "http://127.0.0.1:1", "tunnel_id": "tunnel_" + secrets.token_hex(16), "api_key": "file:" + str(key)},
                "mcp": {
                    "server_urls": [{"channel": "main", "url": "http://127.0.0.1:" + str(port) + "/mcp"}],
                    "oauth_discovery": "disabled",
                    "max_concurrent_requests": 2,
                    "discovery_extra_headers": {"Authorization": "file:" + str(root / "auth-header")},
                },
                "admin_ui": {"open_browser": False},
            }
            with profile.open("x") as f:
                f.write(json.dumps(data) + "\n")
            profile.chmod(0o600)
            for p in (binary, profile, health, meta, home):
                checked_path(p)
            unit = f"""[Unit]
Requires={gun}
After={gun}

[Service]
Type=exec
{condition}ExecStart=/usr/bin/env -i HOME={home} PATH=/usr/local/bin:/usr/bin:/bin LANG=C {binary} dev proxy --backend go --listen 127.0.0.1:0 --profile-file {profile} --health-url-file {health} --url-file {meta} --readiness-timeout 40s --duration 840s
Restart=no
KillMode=control-group
TimeoutStopSec=15s
RuntimeMaxSec=850s
"""
            with path.open("x") as f:
                service_path = path
                f.write(unit)
            R["unit_sha256"] = hashlib.sha256(unit.encode()).hexdigest()
            stamp = datetime.datetime.fromtimestamp(expiry, datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            injected = "1" if R["mode"] == "stop-gateway-recovery" else "0"
            expire_doc = f"[Service]\nType=oneshot\nEnvironment=R20_STOP_GATEWAY_FAULT={injected}\nExecStart={interpreter} {checked_path(guard)} expire {args}\nTimeoutStartSec=90s\n"
            timer_doc = f"[Timer]\nOnCalendar={stamp}\nAccuracySec=100ms\nRandomizedDelaySec=0\nPersistent=false\nUnit={expire}\n"
            for name, content in ((expire, expire_doc), (timer, timer_doc)):
                p = userdir / name
                with p.open("x") as f:
                    aux.append((p, name))
                    f.write(content)
            sysctl("daemon-reload")
            ck("native_guard_bound_all_units", all(str(guard) in sysctl("show", u, "--property=ExecCondition", "--value") for u in (gun, fun, nun, service)))
            sysctl("start", timer)
            ck("native_timer_armed", sysctl("is-active", timer) == "active")
            ck("native_dependencies", all(prior.generated(u) for u in (gun, fun, nun)) and prior.dependency(gun, fun) and prior.dependency(gun, nun) and prior.dependency(service, gun))
            sysctl("start", gun)
            ck("native_stack_active", all(sysctl("is-active", u) == "active" for u in (gun, fun, nun)))
            ck("native_upstream_ready", prior.fixture_ready(fixture))
            gid = prior.check_gateway(gateway, state, {"Image": image_g}, "managed")
            fid = prior.verify_fixture(fixture, state, {"Image": image_f}, "managed")
            ck("direct_gateway_ready", prior.endpoint_ready(cell, state, (root / "token-alpha.txt").read_text()))
            sysctl("start", service)
            deadline = min(state["expires_at"] - 5, time.time() + 90)
            ready = False
            while time.time() < deadline:
                if sysctl("show", service, "--property=ActiveState", "--value") not in ("active", "activating"):
                    break
                pid = int(sysctl("show", service, "--property=MainPID", "--value"))
                if pid > 0 and health.exists() and meta.exists():
                    hurl, hport = loopback(health.read_text().strip(), paths=("", "/", "/readyz", "/healthz"))
                    proxy_ports.add(hport)
                    try:
                        result = activate.invoke_native(binary, "health", "--url-file", str(health), "--pid", str(pid), "--require-control-plane-poll", "--json", timeout=5)
                        if result.returncode == 0:
                            ready = True
                            break
                    except sp.TimeoutExpired:
                        pass
                time.sleep(0.5)
            ck("managed_official_client_ready_and_poll", ready)
            md = json.loads(meta.read_text())
            endpoint, mport = loopback(md["mcp_url"], prefix="/v1/mcp/")
            proxy_ports.add(mport)
            cell.probe(root, endpoint=endpoint)
            checks = json.loads((root / "probe.json").read_text())["checks"]
            native = (root / "native.jsonl").read_bytes()
            rows = [json.loads(line) for line in native.splitlines()]
            ck("actual_joined_mcp_probe", len(checks) == 15 and all(x["pass"] is True for x in checks))
            ck("native_witness", len(rows) == 6 and all(x["ok"] is True for x in rows) and len({x["instance"] for x in rows}) == 1 and len({x["nonce"] for x in rows}) == 1 and sum(x.get("replay") is True for x in rows) == 2)
            ck("same_native_stack_through_tunnel", prior.inspect(gateway)["Id"] == gid and prior.inspect(fixture)["Id"] == fid)
            for name in ("probe.json", "native.jsonl"):
                (OUT / name).write_bytes((root / name).read_bytes())
            token = (root / "token-alpha.txt").read_text()
            ck("preflight_before_deadline", time.time() < expiry)

            while time.time() < expiry + 30 and not (root / "expiry-receipt.json").exists():
                time.sleep(0.1)
            while time.time() < expiry + 30 and sysctl("show", expire, "--property=ActiveState", "--value") == "activating":
                time.sleep(0.1)
            receipt1 = json.loads((root / "expiry-receipt.json").read_text())
            R["expiry_attempt1"] = receipt1
            R["expiry_service_attempt1"] = {k: sysctl("show", expire, "--property=" + k, "--value") for k in ("Result", "ExecMainStatus", "ActiveState")}
            ck("timer_trigger_bound", receipt1["state_sha256"] == digest and expiry <= receipt1["triggered_at"] <= expiry + 5)

            if R["mode"] == "nominal":
                ck("nominal_attempt1_pass", receipt1["attempt"] == 1 and receipt1["cleanup_pass"] is True and receipt1["witness_pass"] is True and not receipt1["errors"] and R["expiry_service_attempt1"]["Result"] == "success" and R["expiry_service_attempt1"]["ExecMainStatus"] == "0")
                witness = (root / "expiry-native.jsonl").read_bytes()
                ck("nominal_witness_bound", hashlib.sha256(witness).hexdigest() == receipt1["witness_sha256"] and witness == native)
                (OUT / "expiry-native.jsonl").write_bytes(witness)
                receipt = receipt1
            else:
                ck("fault_attempt1_isolated", receipt1["attempt"] == 1 and receipt1["cleanup_pass"] is False and receipt1["witness_pass"] is False and receipt1["credentials_absent"] is True and receipt1["errors"] == [{"stage": "stop_gateway", "class": "CalledProcessError"}, {"stage": "capture_witness", "class": "PrerequisiteUnverified"}] and "gateway" not in receipt1["stopped_at"] and {"tunnel", "fixture", "network"} <= set(receipt1["stopped_at"]) and R["expiry_service_attempt1"]["ExecMainStatus"] == "255")
                # Trigger recovery re-entry via the same native oneshot unit.
                sp.run(["systemctl", "--user", "start", expire], capture_output=True, timeout=30)
                receipt2 = json.loads((root / "expiry-receipt.json").read_text())
                R["expiry_attempt2"] = receipt2
                R["expiry_service_attempt2"] = {k: sysctl("show", expire, "--property=" + k, "--value") for k in ("Result", "ExecMainStatus", "ActiveState")}
                journal = [json.loads(x) for x in (root / "expiry-journal.jsonl").read_text().splitlines()]
                R["expiry_journal"] = journal
                ck("recovery_attempt2_converged", receipt2["attempt"] == 2 and receipt2["cleanup_pass"] is True and receipt2["credentials_absent"] is True and "gateway" in receipt2["stopped_at"] and [x["attempt"] for x in journal] == [1, 2])
                receipt = receipt2

            ck("deadline_cleanup_bound", receipt["triggered_at"] <= receipt["cleanup_completed_at"] <= expiry + 45)
            ck("actual_cleanup_verified", receipt["cleanup_pass"] is True and receipt["credentials_absent"] is True and receipt["cleanup"]["engine_ready"] is True and receipt["cleanup"]["fixture_credentials_removed"] is True and all(v is True for v in receipt["cleanup"]["absent"].values()))
            ck("all_runtime_stopped", all(sysctl("show", u, "--property=ActiveState", "--value") == "inactive" for u in (service, gun, fun, nun)) and sysctl("show", service, "--property=MainPID", "--value") == "0")
            ck("all_ingress_closed", port_closed(port) and bool(proxy_ports) and all(port_closed(p) for p in proxy_ports))
            ck("native_stop_stages_complete", set(receipt["stopped_at"]) == {"tunnel", "gateway", "fixture", "network"})
            ck("independent_native_inventory", not {gateway, fixture} & cell.cleanup_inventory(state) and prefix not in cell.cleanup_inventory(state, network=True))
            sp.run(["systemctl", "--user", "start", service], capture_output=True, timeout=25)
            time.sleep(0.5)
            ck("expired_restart_denied", all(sysctl("show", u, "--property=ActiveState", "--value") != "active" for u in (service, gun, fun, nun)) and not {gateway, fixture} & cell.cleanup_inventory(state) and prefix not in cell.cleanup_inventory(state, network=True) and port_closed(port) and all(port_closed(p) for p in proxy_ports))
            params = {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "after-closure", "version": "1"}}
            for route in ("direct", "projected"):
                s = dict(state)
                if route == "projected":
                    s["endpoint"] = endpoint
                try:
                    status, _, _ = cell.invoke(s, "initialize", 1, token, params)
                    denied = status in (401, 403)
                except OSError:
                    denied = True
                ck(route + "_old_bearer_after_closure_denied", denied)
            ck("sticky_guard", sp.run([interpreter, str(guard), "check", str(root), digest, str(Path(lease.__file__).resolve()), str(prior.HELPER), prefix], capture_output=True, timeout=10).returncode == 1)
            (OUT / "expiry-receipt.json").write_text(json.dumps(receipt) + "\n")
            (OUT / "expiry-journal.jsonl").write_bytes((root / "expiry-journal.jsonl").read_bytes())
        finally:
            failures = []
            for path, u in reversed(aux):
                try:
                    sysctl("stop", u)
                except (sp.SubprocessError, OSError):
                    failures.append("aux_stop")
            if service_path is not None:
                try:
                    sysctl("stop", service)
                except (sp.SubprocessError, OSError):
                    failures.append("tunnel_stop")
            for path, u in reversed(owned):
                try:
                    sysctl("stop", u)
                except (sp.SubprocessError, OSError):
                    failures.append("stack_stop")
            paths = owned + aux + ([(service_path, service)] if service_path is not None else [])
            for path, u in paths:
                try:
                    path.unlink()
                except OSError:
                    failures.append("unlink")
            if paths:
                try:
                    sysctl("daemon-reload")
                    listing = sysctl("list-unit-files", "--no-legend", "--no-pager")
                    if any(u in listing for _, u in paths):
                        failures.append("unit_present")
                except (sp.SubprocessError, OSError):
                    failures.append("reload")
            if state is not None:
                for name in ("local-profile.yaml", "local-control.key", "health.url", "proxy-info.json"):
                    (root / name).unlink(missing_ok=True)
                cell.stop(root)
                cleanup = json.loads((root / "cleanup.json").read_text())
                (OUT / "cleanup.json").write_text(json.dumps(cleanup) + "\n")
                ck("native_and_credential_cleanup", cleanup["engine_ready"] is True and cleanup["fixture_credentials_removed"] is True and all(v is True for v in cleanup["absent"].values()) and not any(root.glob("token-*.txt")) and all(not (root / n).exists() for n in ("auth-header", "local-profile.yaml", "local-control.key", "health.url", "proxy-info.json")))
            ck("units_removed", not failures and all(not p.exists() for p, _ in paths))
            ck("all_listeners_closed", port_closed(port) and all(port_closed(p) for p in proxy_ports))
    R["all_pass"] = True
    prior.save()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        R["failure_class"] = type(exc).__name__
        prior.save()
        print(type(exc).__name__, file=sys.stderr)
        sys.exit(1)
