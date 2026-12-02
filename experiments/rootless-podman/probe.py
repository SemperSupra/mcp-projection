#!/usr/bin/env python3
"""Actual rootless Podman runtime/recreation proof of the pinned public joined cell.
Public disposable hosted CI only; no provider credentials or production host.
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

OUT=Path(sys.argv[1]).resolve()
OUT.mkdir(parents=True,exist_ok=True)
helper=Path(sys.argv[2]).resolve()
issuer=Path(sys.argv[3]).resolve()
spec=importlib.util.spec_from_file_location("qualified_cell",helper)
cell=importlib.util.module_from_spec(spec)
spec.loader.exec_module(cell)
record={"schema":"rootless-podman-recreation/1","source":os.getenv("GITHUB_SHA"),
        "run":os.getenv("GITHUB_RUN_ID"),"cell_sha256":hashlib.sha256(helper.read_bytes()).hexdigest(),
        "scope":"disposable rootless runtime, not Quadlet/systemd or hosted-provider qualification",
        "checks":[],"leases":[]}
def save():
    (OUT/"receipt.json").write_text(json.dumps(record,indent=2)+"\n")
def ck(name,result):
    record["checks"].append({"name":name,"pass":bool(result)})
    save()
    print(name,"PASS" if result else "FAIL",flush=True)
    if not result:raise RuntimeError(name)
def native(*args):
    return sp.run(["podman",*args],check=True,capture_output=True,text=True,timeout=45).stdout
def read(path):
    return json.loads(path.read_text())
def stop(root,tag):
    if (root/"cell.json").exists():
        cell.stop(root)
        data=read(root/"cleanup.json")
        ck(tag+"_confirmed_cleanup",data.get("engine_ready") is True
           and data.get("fixture_credentials_removed") is True
           and data.get("absent")=={"gateway":True,"fixture":True,"network":True})
        for name in ("probe.json","native.jsonl","cleanup.json","startup.json"):
            if (root/name).is_file():
                (OUT/(tag+"-"+name)).write_bytes((root/name).read_bytes())
def inspect(s,tag):
    for role in ("fixture","gateway"):
        name=s["prefix"]+"-"+role
        obj=json.loads(native("inspect",name))[0]
        cfg=obj["HostConfig"]
        mounts=obj.get("Mounts",[])
        # Verify the only host bind mounts are the two fixture-owned config
        # files. No engine socket, arbitrary host filesystem, or privilege.
        destinations={m.get("Destination") for m in mounts if m.get("Type")=="bind"}
        ck(tag+"_"+role+"_bounded_mounts",
           destinations==({"/config.yaml","/keys/jwks.json"} if role=="gateway" else set())
           and not any("sock" in str(m.get("Source","")).lower() or "sock" in str(m.get("Destination","")).lower() for m in mounts))
        ck(tag+"_"+role+"_not_privileged",cfg.get("Privileged") is False
           and cfg.get("NetworkMode")!="host")
        if role=="gateway":
            ck(tag+"_gateway_readonly",cfg.get("ReadonlyRootfs") is True)
            ports=obj.get("NetworkSettings",{}).get("Ports",{})
            bindings=ports.get("39200/tcp")
            ck(tag+"_loopback_only",isinstance(bindings,list) and len(bindings)==1
               and bindings[0].get("HostIp")=="127.0.0.1"
               and str(bindings[0].get("HostPort"))==str(s["port"]))
        # Capture configured ceilings and immutable observed image ID, not
        # raw inspection, env, host mounts, or a claim of enforced budgets.
        record["leases"][-1][role]={"image_id":obj.get("Image"),
             "memory_configured":cfg.get("Memory"),"pids_limit":cfg.get("PidsLimit"),
             "cpu_quota":cfg.get("CpuQuota"),"readonly":cfg.get("ReadonlyRootfs")}
        save()
def main():
    if os.getenv("GITHUB_ACTIONS")!="true" or os.getenv("RUNNER_ENVIRONMENT")!="github-hosted" or os.getenv("GITHUB_REPOSITORY")!="SemperSupra/mcp-projection":
        raise RuntimeError("designated disposable public CI only")
    info=json.loads(native("info","--format","json"))
    host=info.get("host",{})
    record["engine"]={"version":info.get("version",{}).get("Version") or info.get("version",{}).get("version"),
                      "rootless":host.get("security",{}).get("rootless"),
                      "network_backend":host.get("networkBackend"),
                      "cgroup_version":host.get("cgroupVersion")}
    ck("native_rootless_engine",os.getuid()!=0 and host.get("security",{}).get("rootless") is True)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    old_token=None
    old_instance=None
    with tempfile.TemporaryDirectory(prefix="rootless-podman-") as directory:
        for index in range(2):
            tag="lease-"+str(index+1)
            root=Path(directory)/tag
            try:
                begin=time.monotonic()
                cell.start(root,"podman",issuer,port,900)
                record["leases"].append({"tag":tag,"startup_seconds":round(time.monotonic()-begin,3)})
                save()
                s=cell.state(root)
                inspect(s,tag)
                if old_token is not None:
                    params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"stale-fixture","version":"1"}}
                    status,_,_=cell.invoke(s,"initialize",1,old_token,params)
                    ck("previous_lease_bearer_denied",status in (401,403))
                begin=time.monotonic()
                cell.probe(root)
                record["leases"][-1]["probe_seconds"]=round(time.monotonic()-begin,3)
                checks=read(root/"probe.json")["checks"]
                ck(tag+"_native_joined_probe",len(checks)==15 and all(x.get("pass") is True for x in checks))
                rows=[json.loads(line) for line in (root/"native.jsonl").read_text().splitlines()]
                instance=rows[0]["instance"]
                ck(tag+"_native_witness",len(rows)==6 and all(x["instance"]==instance for x in rows))
                if old_instance is not None:
                    ck("fresh_instance_after_recreate",instance!=old_instance)
                old_instance=instance
                old_token=(root/"token-alpha.txt").read_text()
            finally:
                stop(root,tag)
            with socket.socket() as sock:
                sock.settimeout(1)
                ck(tag+"_loopback_closed",sock.connect_ex(("127.0.0.1",port))!=0)
    old_token=None
    record["all_pass"]=True
    save()
if __name__=="__main__":
    try:main()
    except Exception as exc:
        record["all_pass"]=False
        record["failure_class"]=type(exc).__name__
        save()
        print(type(exc).__name__,file=sys.stderr)
        sys.exit(1)
