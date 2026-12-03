#!/usr/bin/env python3
"""Public-synthetic qualification of an absolute native systemd lease timer.
A native timer, not the initiating actor, stops the stack at its deadline.
No reboot, hostile clock/root, production or indefinite availability claim."""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import socket
import subprocess as sp
import sys
import tempfile
import time

sys.path.insert(0,str(Path(sys.argv[4]).resolve()/"experiments/lease-render"))
import probe as prior
import lease

OUT,ck,sysctl,cmd=prior.OUT,prior.ck,prior.sysctl,prior.cmd
R=prior.RECEIPT
R.update(schema="absolute-lease-expiry/1",scope="synthetic absolute deadline enforced by native user timer")
guard=Path(__file__).with_name("guard.py").resolve()

def checked_path(p):
    p=Path(p)
    if not p.is_absolute() or p.resolve()!=p or not re.fullmatch(r"/[A-Za-z0-9_./-]+",str(p)):
        raise ValueError("unsafe unit argument")
    return str(p)

def closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1",port))!=0

def main():
    ck("designated_public_runner",(os.getenv("GITHUB_ACTIONS"),os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY"))==("true","github-hosted","SemperSupra/mcp-projection"))
    info=json.loads(cmd("podman","info","--format","json"));host=info["host"]
    R["engine"]={"version":info["version"],"rootless":host["security"]["rootless"],"cgroup_version":host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2",os.getuid()!=0 and host["security"]["rootless"] is True and host["cgroupVersion"]=="v2")
    sysctl("show-environment");ck("user_manager",True)
    import importlib.util
    spec=importlib.util.spec_from_file_location("qualified_cell",prior.HELPER)
    cell=importlib.util.module_from_spec(spec);spec.loader.exec_module(cell)
    ck("pinned_image_constants_match",lease.IMAGE==cell.IMAGE and lease.FIXTURE==cell.FIXTURE)
    with socket.socket() as sock:
        sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
    with tempfile.TemporaryDirectory(prefix="absolute-lease-") as directory:
        root=Path(directory)/"lease"
        state=None;owned=[];aux=[]
        try:
            state=lease.prepare(root,prior.ISSUER,port,60)
            prefix=state["prefix"];deadline=state["expires_at"]
            gateway,fixture=prefix+"-gateway",prefix+"-fixture"
            gun,fun,nun=gateway+".service",fixture+".service",prefix+"-network.service"
            expire=prefix+"-expire.service";timer=prefix+"-expire.timer"
            digest=hashlib.sha256((root/"cell.json").read_bytes()).hexdigest()
            R["deadline"]=deadline;R["state_sha256"]=digest
            args=" ".join(checked_path(p) for p in (root,))+" "+digest+" "+" ".join(checked_path(p) for p in (Path(lease.__file__).resolve(),prior.HELPER))+" "+prefix
            interpreter=checked_path(Path(sys.executable).resolve())
            script=checked_path(guard)
            condition=f"ExecCondition={interpreter} {script} check {args}\n"
            now=int(time.time())
            docs=[]
            for name,unit,content in lease.render(root,state,now):
                if "[Service]\n" in content:content=content.replace("[Service]\n","[Service]\n"+condition,1)
                else:content+="\n[Service]\n"+condition
                docs.append((name,unit,content))
            cfg=Path(os.environ.get("XDG_CONFIG_HOME") or str(Path.home()/".config"))
            qdir=cfg/"containers"/"systemd";qdir.mkdir(parents=True,exist_ok=True)
            userdir=cfg/"systemd"/"user";userdir.mkdir(parents=True,exist_ok=True)
            stamp=datetime.datetime.fromtimestamp(deadline,datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
            service=f"""[Unit]
Description=Expire one synthetic lease

[Service]
Type=oneshot
ExecStart={interpreter} {script} expire {args}
TimeoutStartSec=90s
"""
            timer_doc=f"""[Unit]
Description=Absolute synthetic lease deadline

[Timer]
OnCalendar={stamp}
AccuracySec=100ms
RandomizedDelaySec=0
Persistent=false
Unit={expire}
"""
            listing=sysctl("list-unit-files","--no-legend","--no-pager")
            ck("unique_native_units",all(u not in listing for _,u,_ in docs)
               and all(u not in listing and not (userdir/u).exists() and not (userdir/u).is_symlink() for u in (expire,timer)))
            ck("publish_guarded_quadlets",lease.publish(qdir,docs,owned)=="CREATED")
            for u,content in ((expire,service),(timer,timer_doc)):
                p=userdir/u
                with p.open("x") as f:aux.append((p,u));f.write(content)
            sysctl("daemon-reload")
            ck("native_guards_generated",all(prior.generated(u) and str(guard) in sysctl("show",u,"--property=ExecCondition","--value") for _,u,_ in docs))
            # Arm timer before start; start from a separate initiating process.
            # That process exits while the stack and timer remain active.
            sysctl("start",timer)
            ck("absolute_native_timer_armed",sysctl("is-active",timer)=="active"
               and sysctl("show",timer,"--property=NextElapseUSecRealtime","--value") not in ("","n/a","0"))
            child=sp.run(["systemctl","--user","start",gun],capture_output=True,timeout=30)
            ck("initiating_actor_exited",child.returncode==0)
            ck("native_stack_active",all(sysctl("is-active",u)=="active" for u in (gun,fun,nun)))
            ck("native_upstream_ready",prior.fixture_ready(fixture))
            token=(root/"token-alpha.txt").read_text()
            ck("authenticated_before_deadline",time.time()<deadline and prior.endpoint_ready(cell,state,token))
            cell.probe(root)
            checks=json.loads((root/"probe.json").read_text())["checks"]
            native=(root/"native.jsonl").read_bytes()
            rows=[json.loads(line) for line in native.splitlines()]
            ck("joined_workload_before_deadline",time.time()<deadline and len(checks)==15 and all(x["pass"] is True for x in checks))
            ck("native_witness",len(rows)==6 and all(x["ok"] is True for x in rows) and len({x["instance"] for x in rows})==1
               and len({x["nonce"] for x in rows})==1 and sum(x.get("replay") is True for x in rows)==2)
            for name in ("probe.json","native.jsonl"):(OUT/name).write_bytes((root/name).read_bytes())
            ck("timer_remains_armed_without_initiator",sysctl("is-active",timer)=="active")
            # No stop commands from this observer until the independent timer
            # has executed and the native cleanup receipt has been checked.
            while time.time()<deadline+25:
                if (root/"expiry-receipt.json").exists():break
                time.sleep(.25)
            receipt=json.loads((root/"expiry-receipt.json").read_text())
            marker=json.loads((root/"expired.json").read_text())
            R["expiry"]=receipt
            ck("native_timer_trigger_at_deadline",receipt["state_sha256"]==digest
               and marker["state_sha256"]==digest and deadline<=receipt["triggered_at"]<=deadline+5)
            ck("native_cleanup_within_bound",receipt["triggered_at"]<=receipt["cleanup_completed_at"]<=deadline+25
               and receipt["cleanup"]["engine_ready"] is True and receipt["cleanup"]["fixture_credentials_removed"] is True
               and all(v is True for v in receipt["cleanup"]["absent"].values()))
            ck("runtime_terminated",all(sysctl("show",u,"--property=ActiveState","--value")=="inactive" for u in (gun,fun,nun))
               and closed(port))
            ck("native_timer_service_success",sysctl("show",expire,"--property=Result","--value")=="success")
            ck("sticky_marker_and_credentials_removed",(root/"expired.json").is_file() and not any(root.glob("token-*.txt"))
               and not (root/"auth-header").exists())
            # Negative control: ask the same synthetic units to start again.
            # ExecCondition must prevent recreation independently of old JWT.
            sp.run(["systemctl","--user","start",gun],capture_output=True,timeout=25)
            time.sleep(.5)
            ck("expired_stack_cannot_resurrect",all(sysctl("show",u,"--property=ActiveState","--value")!="active" for u in (gun,fun,nun))
               and not {gateway,fixture}&cell.cleanup_inventory(state)
               and prefix not in cell.cleanup_inventory(state,network=True) and closed(port))
            p={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"expired-test","version":"1"}}
            try:
                status,_,_=cell.invoke(state,"initialize",1,token,p)
                rejected=status in (401,403)
            except OSError:rejected=True
            ck("expired_bearer_no_reachable_service",rejected and closed(port))
            ck("sticky_expiry_guard",sp.run([interpreter,script,"check",str(root),digest,str(Path(lease.__file__).resolve()),str(prior.HELPER),prefix],capture_output=True,timeout=10).returncode==1)
            (OUT/"expiry-receipt.json").write_text(json.dumps(receipt)+"\n")
        finally:
            failures=[]
            for path,u in reversed(aux):
                try:sysctl("stop",u)
                except (sp.SubprocessError,OSError):failures.append("aux_stop")
            for path,u in reversed(owned):
                try:sysctl("stop",u)
                except (sp.SubprocessError,OSError):failures.append("stack_stop")
            for path,u in aux+owned:
                try:path.unlink()
                except OSError:failures.append("unlink")
            if aux or owned:
                try:
                    sysctl("daemon-reload")
                    listing=sysctl("list-unit-files","--no-legend","--no-pager")
                    if any(u in listing for _,u in aux+owned):failures.append("unit_present")
                except (sp.SubprocessError,OSError):failures.append("reload")
            if state is not None:
                cell.stop(root)
                cleanup=json.loads((root/"cleanup.json").read_text())
                (OUT/"cleanup.json").write_text(json.dumps(cleanup)+"\n")
                ck("final_native_and_credential_cleanup",cleanup["engine_ready"] is True and cleanup["fixture_credentials_removed"] is True and all(v is True for v in cleanup["absent"].values()))
            ck("final_units_removed",not failures and all(not p.exists() for p,_ in aux+owned))
            ck("final_listener_closed",closed(port))
    R["all_pass"]=True;prior.save()

if __name__=="__main__":
    try:main()
    except Exception as exc:
        R["failure_class"]=type(exc).__name__;prior.save()
        print(type(exc).__name__,file=sys.stderr);sys.exit(1)
