#!/usr/bin/env python3
"""Public-synthetic integration of the pinned host-native official tunnel dev
proxy with the rendered rootless Quadlet cell and native user service.
No production or hosted control-plane credentials, ingress or activation."""
import hashlib
import measure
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

# Exact public R14 source checkout; reuse its receipt and native helpers.
sys.path.insert(0,str(Path(sys.argv[4]).resolve()/"experiments/lease-render"))
import probe as prior
sys.path.insert(0,str(prior.HELPER.parent.parent/"direct-client-activation"))
import activate
import lease

OUT, ck, sysctl, cmd = prior.OUT, prior.ck, prior.sysctl, prior.cmd
cell = activate.cell
R = prior.RECEIPT
R.update(schema="managed-transport-doe/1",
         scope="paired randomized factorial transport screen on managed synthetic stack")
binary=Path(sys.argv[5]).resolve()
expected_digest=sys.argv[6]

def checked_path(p):
    p=Path(p)
    if not p.is_absolute() or p.resolve()!=p or not re.fullmatch(r"/[A-Za-z0-9_./-]+",str(p)):
        raise ValueError("unsafe service argument")
    return str(p)

def port_closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1",port))!=0

def loopback(value,paths=None,prefix=None):
    value=activate.loopback_url(value,"/")
    u=urllib.parse.urlsplit(value)
    if (paths is not None and u.path not in paths) or (prefix is not None and not u.path.startswith(prefix)):
        raise ValueError("unexpected loopback path")
    return value,u.port

def main():
    ck("designated_public_runner",(os.getenv("GITHUB_ACTIONS"),os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY"))==("true","github-hosted","SemperSupra/mcp-projection"))
    info=json.loads(cmd("podman","info","--format","json"))
    host=info["host"]
    R["engine"]={"version":info["version"],"rootless":host["security"]["rootless"],"cgroup_version":host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2",os.getuid()!=0 and host["security"]["rootless"] is True and host["cgroupVersion"]=="v2")
    sysctl("show-environment")
    ck("native_user_manager_reachable",True)
    R["native_client_sha256"]=activate.sha(binary)
    ck("exact_native_binary",R["native_client_sha256"]==expected_digest)
    ck("pinned_image_constants_match",lease.IMAGE==cell.IMAGE and lease.FIXTURE==cell.FIXTURE)
    image_g=json.loads(cmd("podman","image","inspect",lease.IMAGE))[0]["Id"]
    image_f=json.loads(cmd("podman","image","inspect",lease.FIXTURE))[0]["Id"]
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="managed-tunnel-") as directory:
        root=Path(directory)/"lease"
        state=None
        owned=[]
        service=None
        service_path=None
        service_started=False
        proxy_ports=set()
        try:
            state=lease.prepare(root,prior.ISSUER,port,900)
            prefix=state["prefix"]
            gun,fun,nun=prefix+"-gateway.service",prefix+"-fixture.service",prefix+"-network.service"
            gateway,fixture=prefix+"-gateway",prefix+"-fixture"
            ck("material_precedes_runtime",not {gateway,fixture}&cell.cleanup_inventory(state)
               and prefix not in cell.cleanup_inventory(state,network=True))
            cfg=Path(os.environ.get("XDG_CONFIG_HOME") or str(Path.home()/".config"))
            qdir=cfg/"containers"/"systemd";qdir.mkdir(parents=True,exist_ok=True)
            userdir=cfg/"systemd"/"user";userdir.mkdir(parents=True,exist_ok=True)
            docs=lease.render(root,state,int(time.time()))
            service=prefix+"-tunnel.service"
            path=userdir/service
            listing=sysctl("list-unit-files","--no-legend","--no-pager")
            ck("no_preexisting_units",all(u not in listing for _,u,_ in docs)
               and service not in listing and not path.exists() and not path.is_symlink())
            ck("quadlet_publish",lease.publish(qdir,docs,owned)=="CREATED")
            # Only synthetic local profile material. Explicitly forbid any
            # external default or inherited provider environment.
            profile=root/"local-profile.yaml";key=root/"local-control.key"
            health=root/"health.url";meta=root/"proxy-info.json";home=root/"tunnel-home"
            home.mkdir(mode=0o700)
            with key.open("x") as f:f.write(secrets.token_hex(32))
            key.chmod(0o600)
            data={"config_version":1,"control_plane":{"base_url":"http://127.0.0.1:1",
                  "tunnel_id":"tunnel_"+secrets.token_hex(16),"api_key":"file:"+str(key)},
                  "mcp":{"server_urls":[{"channel":"main","url":"http://127.0.0.1:"+str(port)+"/mcp"}],
                         "oauth_discovery":"disabled","max_concurrent_requests":2,
                         "discovery_extra_headers":{"Authorization":"file:"+str(root/"auth-header")}},
                  "admin_ui":{"open_browser":False}}
            with profile.open("x") as f:f.write(json.dumps(data)+"\n")
            profile.chmod(0o600)
            for p in (binary,profile,health,meta,home):checked_path(p)
            unit=f"""[Unit]
Requires={gun}
After={gun}

[Service]
Type=exec
ExecStart=/usr/bin/env -i HOME={home} PATH=/usr/local/bin:/usr/bin:/bin LANG=C {binary} dev proxy --backend go --listen 127.0.0.1:0 --profile-file {profile} --health-url-file {health} --url-file {meta} --readiness-timeout 40s --duration 840s
Restart=no
KillMode=control-group
TimeoutStopSec=15s
RuntimeMaxSec=850s
"""
            with path.open("x") as f:
                service_path=path
                f.write(unit)
            R["unit_sha256"]=hashlib.sha256(unit.encode()).hexdigest()
            sysctl("daemon-reload")
            ck("native_dependencies",all(prior.generated(u) for u in (gun,fun,nun))
               and prior.dependency(gun,fun) and prior.dependency(gun,nun)
               and prior.dependency(service,gun))
            sysctl("start",gun)
            ck("native_stack_active",all(sysctl("is-active",u)=="active" for u in (gun,fun,nun)))
            ck("native_upstream_ready",prior.fixture_ready(fixture))
            gid=prior.check_gateway(gateway,state,{"Image":image_g},"managed")
            fid=prior.verify_fixture(fixture,state,{"Image":image_f},"managed")
            ck("direct_gateway_ready",prior.endpoint_ready(cell,state,(root/"token-alpha.txt").read_text()))
            sysctl("start",service);service_started=True
            deadline=min(state["expires_at"]-5,time.time()+90)
            ready=False
            while time.time()<deadline:
                if sysctl("show",service,"--property=ActiveState","--value") not in ("active","activating"):
                    break
                pid=int(sysctl("show",service,"--property=MainPID","--value"))
                if pid>0 and health.exists() and meta.exists():
                    hurl,hport=loopback(health.read_text().strip(),paths=("","/","/readyz","/healthz"))
                    proxy_ports.add(hport)
                    try:
                        result=activate.invoke_native(binary,"health","--url-file",str(health),"--pid",str(pid),"--require-control-plane-poll","--json",timeout=5)
                        if result.returncode==0:ready=True;break
                    except sp.TimeoutExpired:pass
                time.sleep(.5)
            # Preserve native state/exit metadata without copying the journal
            # or profile contents into public evidence.
            R["tunnel_start_observation"]={k:sysctl("show",service,"--property="+k,"--value")
                for k in ("ActiveState","SubState","Result","ExecMainCode","ExecMainStatus")}
            R["tunnel_start_observation"]["health_file_present"]=health.exists()
            R["tunnel_start_observation"]["proxy_file_present"]=meta.exists()
            ck("profile_filename_native_contract",profile.suffix==".yaml")
            ck("managed_official_client_ready_and_poll",ready)
            ck("native_service_process",sysctl("is-active",service)=="active"
               and sysctl("show",service,"--property=KillMode","--value")=="control-group"
               and int(sysctl("show",service,"--property=MainPID","--value"))>0)
            md=json.loads(meta.read_text())
            ck("official_local_backend",md.get("backend")=="go-in-memory")
            endpoint,mport=loopback(md["mcp_url"],prefix="/v1/mcp/")
            proxy_ports.add(mport)
            cell.probe(root,endpoint=endpoint)
            checks=json.loads((root/"probe.json").read_text())["checks"]
            native=(root/"native.jsonl").read_bytes()
            rows=[json.loads(line) for line in native.splitlines()]
            ck("actual_joined_mcp_probe",len(checks)==15 and all(x["pass"] is True for x in checks))
            ck("native_witness",len(rows)==6 and all(x["ok"] is True for x in rows)
               and len({x["instance"] for x in rows})==1 and len({x["nonce"] for x in rows})==1
               and sum(x.get("replay") is True for x in rows)==2)
            ck("same_native_stack_through_tunnel",prior.inspect(gateway)["Id"]==gid and prior.inspect(fixture)["Id"]==fid)
            for name in ("probe.json","native.jsonl"):
                (OUT/name).write_bytes((root/name).read_bytes())
            native=measure.benchmark(cell,root,state,endpoint,OUT,os.getenv("RUNNER_ARCH"),int(sys.argv[7]))
            ck("factorial_measurement_native_correlated",True)
            sysctl("stop",service)
            ck("managed_tunnel_stopped",sysctl("show",service,"--property=ActiveState","--value")=="inactive"
               and sysctl("show",service,"--property=MainPID","--value")=="0")
            ck("tunnel_listeners_closed",bool(proxy_ports) and all(port_closed(p) for p in proxy_ports))
            ck("gateway_still_owned_and_active",sysctl("is-active",gun)=="active" and prior.inspect(gateway)["Id"]==gid)
            cell.engine(state,"cp",fixture+":/evidence/direct.jsonl",str(root/"native-final.jsonl"))
            ck("final_witness_matches",native==(root/"native-final.jsonl").read_bytes())
            (OUT/"native-final.jsonl").write_bytes(native)
            ck("unit_sources_unchanged",service_path.read_text()==unit and
               all(p.read_text()==content for (p,_),(_,_,content) in zip(owned,docs)))
        finally:
            failures=[]
            if service_path is not None:
                try:sysctl("stop",service)
                except (sp.SubprocessError,OSError):failures.append("tunnel_stop")
            for path,u in reversed(owned):
                try:sysctl("stop",u)
                except (sp.SubprocessError,OSError):failures.append("stack_stop")
            paths=owned+([(service_path,service)] if service_path is not None else [])
            for path,u in paths:
                try:path.unlink()
                except OSError:failures.append("unlink")
            if paths:
                try:
                    sysctl("daemon-reload")
                    listing=sysctl("list-unit-files","--no-legend","--no-pager")
                    if any(u in listing for _,u in paths):failures.append("unit_present")
                except (sp.SubprocessError,OSError):failures.append("reload")
            if state is not None:
                for name in ("local-profile.yaml","local-control.key","health.url","proxy-info.json"):
                    (root/name).unlink(missing_ok=True)
                cell.stop(root)
                cleanup=json.loads((root/"cleanup.json").read_text())
                (OUT/"cleanup.json").write_text(json.dumps(cleanup)+"\n")
                ck("native_and_credential_cleanup",cleanup["engine_ready"] is True
                   and cleanup["fixture_credentials_removed"] is True and all(v is True for v in cleanup["absent"].values())
                   and not any(root.glob("token-*.txt"))
                   and all(not (root/n).exists() for n in ("auth-header","local-profile.yaml","local-control.key","health.url","proxy-info.json")))
            ck("units_removed",not failures and all(not p.exists() for p,_ in paths))
            ck("all_listeners_closed",port_closed(port) and all(port_closed(p) for p in proxy_ports))
    R["all_pass"]=True
    prior.save()

if __name__=="__main__":
    try:main()
    except Exception as exc:
        R["failure_class"]=type(exc).__name__;prior.save()
        print(type(exc).__name__,file=sys.stderr);sys.exit(1)
