#!/usr/bin/env python3
"""R17 native deployment recovery experiment with separate killed publishers."""
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import signal
import socket
import subprocess as sp
import sys
import tempfile
import time

lease_dir=Path(sys.argv[4]).resolve()/"experiments/lease-render"
txn_dir=Path(sys.argv[5]).resolve()/"experiments/publication-doe"
sys.path.insert(0,str(lease_dir));import probe as prior
sys.path.insert(0,str(txn_dir));import transaction
import lease
OUT,ck,sysctl,cmd=prior.OUT,prior.ck,prior.sysctl,prior.cmd
R=prior.RECEIPT
R.update(schema="native-publication-recovery-screen/1",scope="native actor-loss recovered deployment",cases=[],controls=[])
PLAN=json.loads(Path(__file__).with_name("plan.json").read_text())
publisher=Path(__file__).with_name("publisher.py").resolve()

def invoke(root,qdir,mode="publish",boundary=0):
    start=time.perf_counter_ns()
    proc=sp.run([sys.executable,str(publisher),str(root),str(qdir),str(lease_dir),str(txn_dir),mode,str(boundary)],
                capture_output=True,text=True,timeout=30)
    return {"returncode":proc.returncode,"seconds":(time.perf_counter_ns()-start)/1e9,
            "result":json.loads(proc.stdout) if proc.stdout.strip() else None}

def snapshot(qdir,docs):
    rows={}
    for name,_,_ in docs:
        p=qdir/name
        if p.exists() or p.is_symlink():
            st=p.lstat()
            if p.is_symlink() or not p.is_file():raise RuntimeError("foreign nonregular unit")
            rows[name]={"dev":st.st_dev,"ino":st.st_ino,"mtime_ns":st.st_mtime_ns,
                        "sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
    return rows

def owns(root,qdir,docs):
    return all(transaction.same_inode(root/"journal"/name,qdir/name)
        and (qdir/name).read_text()==content for name,_,content in docs)

def closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1",port))!=0

def run_case(qdir,cell,boundary,rep,precommit):
    tag=("stage-" if precommit else "publish-")+str(boundary)+"-r"+str(rep)
    row={"tag":tag,"boundary":boundary,"rep":rep,"pass":False,"cleanup_pass":False}
    R["controls" if precommit else "cases"].append(row);prior.save()
    with tempfile.TemporaryDirectory(prefix="native-publication-",dir=qdir.parent) as directory:
        root=Path(directory)/"lease"
        state=None;docs=[];units=[];reloaded=False
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        try:
            state=lease.prepare(root,prior.ISSUER,port,900)
            prefix=state["prefix"];gateway=prefix+"-gateway";fixture=prefix+"-fixture"
            gun,fun,nun=gateway+".service",fixture+".service",prefix+"-network.service"
            units=[gun,fun,nun]
            docs=lease.render(root,state,int(time.time()))
            ck(tag+"_same_filesystem",root.stat().st_dev==qdir.stat().st_dev)
            listing=sysctl("list-unit-files","--no-legend","--no-pager")
            ck(tag+"_empty_owned_scope",not snapshot(qdir,docs) and all(u not in listing for u in units))
            ck(tag+"_no_native_objects_before_publication",not {gateway,fixture}&cell.cleanup_inventory(state)
               and prefix not in cell.cleanup_inventory(state,network=True) and closed(port))
            first=invoke(root,qdir,"stage" if precommit else "publish",boundary)
            row["fault"]=first
            ck(tag+"_actual_process_death",first["returncode"]==-signal.SIGKILL)
            partial=snapshot(qdir,docs);row["partial_count"]=len(partial)
            ck(tag+"_expected_partial_count",len(partial)==(0 if precommit else boundary))
            ck(tag+"_no_early_native_start",not {gateway,fixture}&cell.cleanup_inventory(state)
               and prefix not in cell.cleanup_inventory(state,network=True) and closed(port))
            recovered=invoke(root,qdir);row["recovery"]=recovered
            if precommit:
                ck(tag+"_precommit_safe_hold",recovered["returncode"]==3 and recovered["result"]["status"]=="HOLD"
                   and not snapshot(qdir,docs) and not (root/"journal"/"plan.json").exists())
                row["pass"]=True
                return
            ck(tag+"_recovered_exact_complete",recovered["returncode"]==0 and recovered["result"]["verified"] is True
               and recovered["result"]["created"]==3-boundary and owns(root,qdir,docs))
            after=snapshot(qdir,docs)
            ck(tag+"_partial_inode_and_bytes_preserved",all(after[n]==v for n,v in partial.items()))
            repeat=invoke(root,qdir);row["repeat"]=repeat
            ck(tag+"_fresh_process_noop",repeat["returncode"]==0 and repeat["result"]["status"]=="NOOP"
               and snapshot(qdir,docs)==after)
            # Only the independently reconciled complete plan may be loaded.
            start=time.perf_counter_ns()
            reloaded=True
            sysctl("daemon-reload")
            ck(tag+"_native_generated_dependencies",all(prior.generated(u) for u in units)
               and prior.dependency(gun,fun) and prior.dependency(gun,nun) and prior.dependency(fun,nun))
            sysctl("start",gun)
            ck(tag+"_native_active",all(sysctl("is-active",u)=="active" for u in units))
            ck(tag+"_owned_network",prior.native_network(prefix)["labels"].get("toolbelt.fixture")==prefix)
            ck(tag+"_native_upstream_ready",prior.fixture_ready(fixture))
            token=(root/"token-alpha.txt").read_text()
            ck(tag+"_authenticated_ready",prior.endpoint_ready(cell,state,token))
            row["ready_seconds"]=(time.perf_counter_ns()-start)/1e9
            image_g=json.loads(cmd("podman","image","inspect",lease.IMAGE))[0]["Id"]
            image_f=json.loads(cmd("podman","image","inspect",lease.FIXTURE))[0]["Id"]
            prior.check_gateway(gateway,state,{"Image":image_g},tag)
            prior.verify_fixture(fixture,state,{"Image":image_f},tag)
            cell.probe(root)
            checks=json.loads((root/"probe.json").read_text())["checks"]
            native=(root/"native.jsonl").read_bytes()
            rows=[json.loads(line) for line in native.splitlines()]
            ck(tag+"_joined_native_probe",len(checks)==15 and all(x["pass"] is True for x in checks))
            ck(tag+"_native_witness",len(rows)==6 and all(x["ok"] is True for x in rows)
                and len({x["instance"] for x in rows})==1 and len({x["nonce"] for x in rows})==1
                and sum(x.get("replay") is True for x in rows)==2)
            for name in ("probe.json","native.jsonl"):
                (OUT/(tag+"-"+name)).write_bytes((root/name).read_bytes())
            ck(tag+"_unit_identity_unchanged",owns(root,qdir,docs) and snapshot(qdir,docs)==after)
            row["pass"]=True
        except Exception as exc:
            row["failure_class"]=type(exc).__name__
        finally:
            # Do not stop or delete foreign units; the native experiment has
            # no other cooperating manager changing the observed files.
            failures=[]
            if reloaded:
                for name,unit,content in reversed(docs):
                    try:
                        if transaction.same_inode(root/"journal"/name,qdir/name) and (qdir/name).read_text()==content:
                            sysctl("stop",unit)
                        else:failures.append("unit_ownership_unknown")
                    except Exception:failures.append("unit_stop")
            if docs and (root/"journal"/"plan.json").is_file():
                try:
                    rollback=invoke(root,qdir,"rollback");row["rollback"]=rollback
                    if rollback["returncode"]!=0 or rollback["result"]["status"]!="ROLLED_BACK":failures.append("rollback")
                except Exception:failures.append("rollback_exception")
            if docs:
                try:
                    sysctl("daemon-reload")
                    listing=sysctl("list-unit-files","--no-legend","--no-pager")
                    if snapshot(qdir,docs) or any(u in listing for u in units):failures.append("unit_present")
                except Exception:failures.append("unit_inventory")
            if state is not None:
                try:
                    cell.stop(root)
                    cleanup=json.loads((root/"cleanup.json").read_text())
                    (OUT/(tag+"-cleanup.json")).write_text(json.dumps(cleanup)+"\n")
                    if not(cleanup["engine_ready"] is True and cleanup["fixture_credentials_removed"] is True
                           and all(v is True for v in cleanup["absent"].values())
                           and not any(root.glob("token-*.txt")) and not (root/"auth-header").exists()):
                        failures.append("native_cleanup")
                except Exception:failures.append("cell_cleanup")
            if not closed(port):failures.append("listener")
            row["cleanup_pass"]=not failures
            row["cleanup_errors"]=failures
            prior.save()
            if failures:raise RuntimeError("cleanup unknown; halt subsequent cases")

def main():
    ck("designated_public_runner",(os.getenv("GITHUB_ACTIONS"),os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY"))==("true","github-hosted","SemperSupra/mcp-projection"))
    info=json.loads(cmd("podman","info","--format","json"));host=info["host"]
    R["engine"]={"version":info["version"],"rootless":host["security"]["rootless"],"cgroup_version":host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2",os.getuid()!=0 and host["security"]["rootless"] is True and host["cgroupVersion"]=="v2")
    sysctl("show-environment");ck("user_manager",True)
    spec=importlib.util.spec_from_file_location("qualified_cell",prior.HELPER)
    cell=importlib.util.module_from_spec(spec);spec.loader.exec_module(cell)
    ck("pinned_image_constants_match",lease.IMAGE==cell.IMAGE and lease.FIXTURE==cell.FIXTURE)
    qdir=Path(os.environ.get("XDG_CONFIG_HOME") or str(Path.home()/".config"))/"containers"/"systemd"
    qdir.mkdir(parents=True,exist_ok=True)
    transaction.trusted(qdir)
    arch=os.getenv("RUNNER_ARCH");R["arch"]=arch
    cases=[(b,r,False) for b in (1,2,3) for r in (1,2)]+[(b,1,True) for b in (1,2,3)]
    random.Random(1702+(0 if arch=="X64" else 1)).shuffle(cases)
    R["order"]=[["stage" if p else "publish",b,r] for b,r,p in cases];prior.save()
    for b,r,p in cases:run_case(qdir,cell,b,r,p)
    ck("all_predeclared_cases_and_controls",len(R["cases"])==6 and len(R["controls"])==3
       and all(x["pass"] and x["cleanup_pass"] for x in R["cases"]+R["controls"]))
    R["all_pass"]=True;prior.save()

if __name__=="__main__":
    try:main()
    except Exception as exc:
        R["failure_class"]=type(exc).__name__;prior.save()
        print(type(exc).__name__,file=sys.stderr);sys.exit(1)
