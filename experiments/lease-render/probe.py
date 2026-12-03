#!/usr/bin/env python3
"""Public-synthetic native qualification of independent lease preparation,
deterministic unit rendering, two fresh leases and full cleanup."""
import hashlib
import copy
import lease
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
RECEIPT = {"schema": "quadlet-lease-renderer/1",
           "source": os.getenv("GITHUB_SHA"), "run": os.getenv("GITHUB_RUN_ID"),
           "cell_sha256": hashlib.sha256(HELPER.read_bytes()).hexdigest(),
           "scope": "standalone synthetic lease material and native rendered Quadlet stack",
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
       cfg.get("Memory") == 256 * 1024 * 1024 and cfg.get("PidsLimit") == 64
       and cfg.get("CpuQuota", 0) > 0 and cfg["CpuQuota"] == cfg.get("CpuPeriod"))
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
       cfg.get("Memory") == 768 * 1024 * 1024 and cfg.get("PidsLimit") == 128
       and cfg.get("CpuQuota", 0) > 0 and cfg["CpuQuota"] == cfg.get("CpuPeriod"))
    ck(tag + "_fixture_not_host_published",
       not any(obj["NetworkSettings"].get("Ports", {}).values()))
    return obj["Id"]

def must_reject(fn, error=ValueError):
    try:
        fn()
    except error:
        return True
    return False

def run_lease(root, cell, port, old, index, image_g, image_f):
    tag = "lease-" + str(index)
    owned = []
    state = None
    try:
        # Prepare before any native runtime creation.
        state = lease.prepare(root, ISSUER, port, 900)
        prefix = state["prefix"]
        gateway, fixture = prefix+"-gateway", prefix+"-fixture"
        gun, fun, nun = gateway+".service", fixture+".service", prefix+"-network.service"
        ck(tag+"_material_without_runtime", not {gateway,fixture} & cell.cleanup_inventory(state)
           and prefix not in cell.cleanup_inventory(state, network=True))
        ck(tag+"_issuer_key_destroyed", not (root/"private.pem").exists()
           and (root/"token-alpha.txt").stat().st_mode & 0o077 == 0)
        now = int(time.time())
        docs = lease.render(root, state, now)
        ck(tag+"_render_deterministic", docs == lease.render(root, state, now+1))
        ck(tag+"_expired_lease_rejected", must_reject(lambda: lease.render(root, state, state["expires_at"])))
        ck(tag+"_existing_root_rejected", must_reject(lambda: lease.prepare(root, ISSUER, port, 900)))
        for key, value in (("engine","docker"),("prefix","bad\nname"),("port",True),
                           ("gateway_image","other"),("ttl",1201)):
            broken = dict(state, **{key:value})
            ck(tag+"_invalid_"+key+"_rejected", must_reject(lambda: lease.render(root, broken, now)))
        ck(tag+"_unsafe_path_rejected", must_reject(lambda: lease.render(root.parent/"bad path", state, now)))
        qdir = Path(os.environ.get("XDG_CONFIG_HOME", str(Path.home()/".config")))/"containers"/"systemd"
        qdir.mkdir(parents=True, exist_ok=True)
        listing = sysctl("list-unit-files","--no-legend","--no-pager")
        ck(tag+"_no_preexisting_units", all(unit not in listing for _,unit,_ in docs))
        # Deliberate unrelated-file collision in a separate scratch directory.
        with tempfile.TemporaryDirectory(prefix="quadlet-plan-conflict-") as tmp:
            d=Path(tmp); conflict=d/docs[0][0]; conflict.write_text("unrelated\n")
            ck(tag+"_foreign_file_preserved", must_reject(lambda: lease.publish(d,docs,[]), FileExistsError)
               and conflict.read_text()=="unrelated\n" and len(list(d.iterdir()))==1)
        ck(tag+"_publish_created", lease.publish(qdir, docs, owned)=="CREATED")
        before=[(p.stat().st_ino,p.stat().st_mtime_ns,p.read_bytes()) for p,_ in owned]
        ck(tag+"_publish_noop", lease.publish(qdir,docs,owned)=="NOOP"
           and before==[(p.stat().st_ino,p.stat().st_mtime_ns,p.read_bytes()) for p,_ in owned])
        ck(tag+"_unowned_repeat_denied", must_reject(lambda: lease.publish(qdir,docs,[]), FileExistsError))
        sysctl("daemon-reload")
        ck(tag+"_generated_dependencies", all(generated(u) for u in (gun,fun,nun))
           and dependency(gun,fun) and dependency(gun,nun) and dependency(fun,nun))
        sysctl("start",gun)
        ck(tag+"_all_active", all(sysctl("is-active",u)=="active" for u in (gun,fun,nun)))
        ck(tag+"_network_owned", native_network(prefix)["labels"].get("toolbelt.fixture")==prefix)
        ck(tag+"_upstream_ready",fixture_ready(fixture))
        gid=check_gateway(gateway,state,{"Image":image_g},tag)
        fid=verify_fixture(fixture,state,{"Image":image_f},tag)
        ck(tag+"_both_on_owned_network",all(set(inspect(n)["NetworkSettings"]["Networks"])=={prefix} for n in (gateway,fixture)))
        token=(root/"token-alpha.txt").read_text()
        ck(tag+"_authenticated_ready",endpoint_ready(cell,state,token))
        if old is not None:
            ck(tag+"_fresh_lease_identity",prefix!=old["prefix"] and token!=old["token"]
               and gid!=old["gid"] and fid!=old["fid"])
            params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"stale-fixture","version":"1"}}
            status,_,_=cell.invoke(state,"initialize",1,old["token"],params)
            ck(tag+"_old_bearer_denied",status in (401,403))
        cell.probe(root)
        checks=json.loads((root/"probe.json").read_text())["checks"]
        rows=[json.loads(line) for line in (root/"native.jsonl").read_text().splitlines()]
        instance=rows[0]["instance"]
        ck(tag+"_native_joined_probe",len(checks)==15 and all(x["pass"] is True for x in checks))
        ck(tag+"_fresh_native_witness",len(rows)==6 and all(x["instance"]==instance for x in rows)
           and (old is None or instance!=old["instance"]))
        for n in ("probe.json","native.jsonl"):
            (OUT/(tag+"-"+n)).write_bytes((root/n).read_bytes())
        RECEIPT["cycles"].append({"tag":tag,"native_instance":instance,
            "unit_hashes":[hashlib.sha256(content.encode()).hexdigest() for _,_,content in docs]})
        ck(tag+"_unit_sources_unchanged",all(p.read_text()==content for (p,_),(_,_,content) in zip(owned,docs)))
        return {"prefix":prefix,"token":token,"gid":gid,"fid":fid,"instance":instance}
    finally:
        failures=[]
        for path,unit in reversed(owned):
            try:sysctl("stop",unit)
            except (sp.SubprocessError,OSError):failures.append("stop")
        for path,unit in owned:
            try:path.unlink()
            except OSError:failures.append("unlink")
        if owned:
            try:
                sysctl("daemon-reload")
                listing=sysctl("list-unit-files","--no-legend","--no-pager")
                if any(unit in listing for _,unit in owned):failures.append("generated_unit_present")
            except (sp.SubprocessError,OSError):failures.append("reload")
        if state is not None:
            cell.stop(root)
            cleanup=json.loads((root/"cleanup.json").read_text())
            (OUT/(tag+"-cleanup.json")).write_text(json.dumps(cleanup)+"\n")
            ck(tag+"_native_and_credential_cleanup",cleanup["engine_ready"] is True
               and cleanup["fixture_credentials_removed"] is True
               and all(v is True for v in cleanup["absent"].values())
               and not any(root.glob("token-*.txt")) and not (root/"auth-header").exists())
        ck(tag+"_units_removed",not failures and all(not path.exists() for path,_ in owned))
        with socket.socket() as sock:
            sock.settimeout(1)
            ck(tag+"_listener_closed",sock.connect_ex(("127.0.0.1",port))!=0)

def main():
    if (os.getenv("GITHUB_ACTIONS"),os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY"))!=("true","github-hosted","SemperSupra/mcp-projection"):
        raise RuntimeError("designated public hosted CI only")
    info=json.loads(cmd("podman","info","--format","json"))
    host=info["host"]
    RECEIPT["engine"]={"version":info["version"],"rootless":host["security"]["rootless"],"cgroup_version":host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2",os.getuid()!=0 and host["security"]["rootless"] is True and host["cgroupVersion"]=="v2")
    sysctl("show-environment")
    ck("user_systemd_reachable",True)
    spec=importlib.util.spec_from_file_location("qualified_cell",HELPER)
    cell=importlib.util.module_from_spec(spec);spec.loader.exec_module(cell)
    ck("pinned_image_constants_match",lease.IMAGE==cell.IMAGE and lease.FIXTURE==cell.FIXTURE)
    image_g=json.loads(cmd("podman","image","inspect",lease.IMAGE))[0]["Id"]
    image_f=json.loads(cmd("podman","image","inspect",lease.FIXTURE))[0]["Id"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="lease-render-") as directory:
        old=run_lease(Path(directory)/"first",cell,port,None,1,image_g,image_f)
        run_lease(Path(directory)/"second",cell,port,old,2,image_g,image_f)
        old=None
    RECEIPT["all_pass"]=True
    save()

if __name__=="__main__":
    try:main()
    except Exception as exc:
        RECEIPT["failure_class"]=type(exc).__name__
        save()
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(1)
