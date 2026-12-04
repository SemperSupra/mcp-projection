#!/usr/bin/env python3
"""Public synthetic lock-scope experiment. Native operations; no live effects."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import importlib.util
import json
import os
from pathlib import Path
import random
import secrets
import socket
import statistics
import subprocess as sp
import sys
import tempfile
import threading
import time

sys.path.insert(0,str(Path(sys.argv[4]).resolve()/"experiments/lease-render"))
import probe as prior
import lease
OUT,ck,sysctl,cmd=prior.OUT,prior.ck,prior.sysctl,prior.cmd
R=prior.RECEIPT
R.update(schema="synthetic-lock-scope-doe/1",scope="actual direct gateway synthetic lock granularity",treatments=[])
PLAN=json.loads(Path(__file__).with_name("plan.json").read_text())

def closed(port):
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1",port))!=0

def benchmark(cell,root,state,policy,mix):
    token=(root/"token-alpha.txt").read_text()
    params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"lock-screen","version":"1"}}
    barrier=threading.Barrier(2)
    def worker(index,role):
        rows=[]
        try:
            status,r,session=cell.invoke(state,"initialize",1,token,params)
            if status!=200 or not r.get("result"):raise RuntimeError("initialize")
            status,_,_=cell.invoke(state,"notifications/initialized",2,token,{},session,True)
            if status not in (200,202,204):raise RuntimeError("notification")
            def call(i):
                nonce=secrets.token_hex(12);start=time.perf_counter_ns()
                d={};error=None;status=None;ok=False
                try:
                    status,r,_=cell.invoke(state,"tools/call",100+i,token,{"name":role+"_status","arguments":{"nonce":nonce}},session)
                    res=r.get("result",{});d=json.loads(res["content"][0]["text"])
                    ok=(status==200 and res.get("isError") is not True and d.get("ok") is True
                        and d.get("nonce")==nonce and d.get("role")==role and d.get("read_only") is True
                        and d.get("operation")=="status" and d.get("lock_policy")==policy and bool(d.get("instance"))
                        and (bool(d.get("sha256")) if role=="storage" else d.get("identity")=="fixture-only")
                        and all(type(d.get(k)) is int for k in ("queued_ns","acquired_ns","finished_ns","wait_ns","service_ns")))
                    if not ok:error="response_mismatch"
                except Exception as exc:error=type(exc).__name__
                end=time.perf_counter_ns()
                rows.append({"worker":index,"role":role,"nonce":nonce,"ordinal":i,"warmup":i==0,
                    "ok":ok,"error":error,"http":status,"start_ns":start,"end_ns":end,
                    "latency_ms":(end-start)/1e6,"native":{k:d.get(k) for k in ("instance","sha256","identity","lock_policy","queued_ns","acquired_ns","finished_ns","wait_ns","service_ns")}})
            call(0);barrier.wait(timeout=45)
            for i in range(1,9):call(i)
            return {"worker":index,"rows":rows}
        except Exception as exc:
            barrier.abort();return {"worker":index,"rows":rows,"error":type(exc).__name__}
    with ThreadPoolExecutor(max_workers=2) as pool:
        futures=[pool.submit(worker,i,role) for i,role in enumerate(("storage","storage" if mix=="homogeneous" else "shell"))]
        workers=[f.result(timeout=240) for f in futures]
    return workers

def run_case(cell,code,policy,mix,image_g,image_f):
    row={"code":code,"policy":policy,"mix":mix,"pass":False,"cleanup_pass":False}
    R["treatments"].append(row);prior.save()
    with tempfile.TemporaryDirectory(prefix="lock-scope-") as directory:
        root=Path(directory)/"lease";state=None;owned=[]
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
        try:
            state=lease.prepare(root,prior.ISSUER,port,900)
            prefix=state["prefix"];gateway=prefix+"-gateway";fixture=prefix+"-fixture"
            gun,fun,nun=gateway+".service",fixture+".service",prefix+"-network.service"
            docs=[]
            for name,unit,content in lease.render(root,state,int(time.time())):
                if unit==fun:
                    anchor="Environment=DIRECT_FIXTURE_TTL=900\n"
                    if content.count(anchor)!=1:raise RuntimeError("fixture render drift")
                    content=content.replace(anchor,anchor+"Environment=DIRECT_FIXTURE_LOCK_POLICY="+policy+"\n")
                docs.append((name,unit,content))
            qdir=Path(os.environ.get("XDG_CONFIG_HOME") or str(Path.home()/".config"))/"containers"/"systemd"
            qdir.mkdir(parents=True,exist_ok=True)
            listing=sysctl("list-unit-files","--no-legend","--no-pager")
            ck(code+"_unique_scope",all(unit not in listing and not (qdir/name).exists() and not (qdir/name).is_symlink() for name,unit,_ in docs))
            ck(code+"_no_native_objects",not {gateway,fixture}&cell.cleanup_inventory(state)
                and prefix not in cell.cleanup_inventory(state,network=True))
            ck(code+"_publish",lease.publish(qdir,docs,owned)=="CREATED")
            sysctl("daemon-reload")
            ck(code+"_native_dependencies",all(prior.generated(u) for u in (gun,fun,nun))
                and prior.dependency(gun,fun) and prior.dependency(gun,nun) and prior.dependency(fun,nun))
            sysctl("start",gun)
            ck(code+"_native_active",all(sysctl("is-active",u)=="active" for u in (gun,fun,nun)))
            ck(code+"_native_upstream_ready",prior.fixture_ready(fixture))
            prior.check_gateway(gateway,state,{"Image":image_g},code)
            prior.verify_fixture(fixture,state,{"Image":image_f},code)
            ck(code+"_authenticated_ready",prior.endpoint_ready(cell,state,(root/"token-alpha.txt").read_text()))
            cell.probe(root)
            base=(root/"native.jsonl").read_bytes()
            (OUT/(code+"-probe.json")).write_bytes((root/"probe.json").read_bytes())
            (OUT/(code+"-native.jsonl")).write_bytes(base)
            workers=benchmark(cell,root,state,policy,mix);row["workers"]=workers;prior.save()
            rows=[r for w in workers for r in w["rows"]];timed=[r for r in rows if not r["warmup"]]
            ck(code+"_complete_calls",len(rows)==18 and len(timed)==16 and all(r["ok"] for r in rows)
                and not any("error" in w for w in workers))
            cell.engine(state,"cp",fixture+":/evidence/direct.jsonl",str(root/"benchmark-native.jsonl"))
            raw=(root/"benchmark-native.jsonl").read_bytes()
            (OUT/(code+"-benchmark-native.jsonl")).write_bytes(raw)
            baseline=[json.loads(line) for line in base.splitlines()]
            native=[json.loads(line) for line in raw.splitlines()]
            actual=native[len(baseline):];by_nonce={r["nonce"]:r for r in actual}
            ck(code+"_native_nonce_correlation",native[:len(baseline)]==baseline and len(baseline)==6
                and len(actual)==len(by_nonce)==len(rows)
                and len({r["instance"] for r in native})==1
                and all(r["nonce"] in by_nonce and by_nonce[r["nonce"]]["role"]==r["role"]
                    and by_nonce[r["nonce"]]["ok"] is True and by_nonce[r["nonce"]]["read_only"] is True
                    and all(by_nonce[r["nonce"]].get(k)==v for k,v in r["native"].items()) for r in rows))
            ck(code+"_native_clock_consistency",all(r["queued_ns"]<=r["acquired_ns"]<=r["finished_ns"]
                and r["wait_ns"]==r["acquired_ns"]-r["queued_ns"]
                and r["service_ns"]==r["finished_ns"]-r["acquired_ns"] for r in actual))
            def overlap(a,b):return max(0,min(a["finished_ns"],b["finished_ns"])-max(a["acquired_ns"],b["acquired_ns"]))
            pairs=[(a,b) for i,a in enumerate(actual) for b in actual[i+1:]]
            ck(code+"_same_role_serialization",all(overlap(a,b)==0 for a,b in pairs if a["role"]==b["role"]))
            if policy=="global":ck(code+"_global_serialization",all(overlap(a,b)==0 for a,b in pairs))
            timed_native=[by_nonce[r["nonce"]] for r in timed]
            span=(max(r["end_ns"] for r in timed)-min(r["start_ns"] for r in timed))/1e9
            row.update(p50_ms=statistics.median(r["latency_ms"] for r in timed),goodput_per_s=len(timed)/span,
                median_wait_ms=statistics.median(r["wait_ns"]/1e6 for r in timed_native),
                median_service_ms=statistics.median(r["service_ns"]/1e6 for r in timed_native),
                cross_role_overlap_pairs=sum(overlap(a,b)>0 for a,b in pairs if a["role"]!=b["role"]),
                timed_attempts=len(timed),successes=len(timed),pass_=True)
            row["pass"]=True;prior.save()
        except Exception as exc:row["failure_class"]=type(exc).__name__
        finally:
            failures=[]
            for path,u in reversed(owned):
                try:sysctl("stop",u)
                except (sp.SubprocessError,OSError):failures.append("stop")
            for path,u in owned:
                try:path.unlink()
                except OSError:failures.append("unlink")
            if owned:
                try:
                    sysctl("daemon-reload")
                    listing=sysctl("list-unit-files","--no-legend","--no-pager")
                    if any(u in listing or p.exists() for p,u in owned):failures.append("unit_present")
                except Exception:failures.append("inventory")
            if state is not None:
                try:
                    cell.stop(root);c=json.loads((root/"cleanup.json").read_text())
                    (OUT/(code+"-cleanup.json")).write_text(json.dumps(c)+"\n")
                    if not(c["engine_ready"] is True and c["fixture_credentials_removed"] is True
                        and all(v is True for v in c["absent"].values())):failures.append("native_cleanup")
                except Exception:failures.append("cell_cleanup")
            if not closed(port):failures.append("listener")
            row["cleanup_pass"]=not failures;row["cleanup_errors"]=failures;prior.save()
            if failures:raise RuntimeError("cleanup unknown")

def main():
    ck("designated_public_runner",(os.getenv("GITHUB_ACTIONS"),os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY"))==("true","github-hosted","SemperSupra/mcp-projection"))
    info=json.loads(cmd("podman","info","--format","json"));host=info["host"]
    R["engine"]={"version":info["version"],"rootless":host["security"]["rootless"],"cgroup_version":host["cgroupVersion"]}
    ck("native_rootless_cgroup_v2",os.getuid()!=0 and host["security"]["rootless"] is True and host["cgroupVersion"]=="v2")
    sysctl("show-environment");ck("user_manager",True)
    spec=importlib.util.spec_from_file_location("qualified_cell",prior.HELPER)
    cell=importlib.util.module_from_spec(spec);spec.loader.exec_module(cell)
    ck("pinned_image_constants_match",lease.IMAGE==cell.IMAGE and lease.FIXTURE==cell.FIXTURE)
    image_g=json.loads(cmd("podman","image","inspect",lease.IMAGE))[0]["Id"]
    image_f=json.loads(cmd("podman","image","inspect",lease.FIXTURE))[0]["Id"]
    arch=os.getenv("RUNNER_ARCH");rep=int(sys.argv[5])
    ck("planned_block",arch in ("X64","ARM64") and 1<=rep<=4)
    seqs=list(PLAN["williams_sequences"]);random.Random(1801+(arch=="ARM64")).shuffle(seqs)
    sequence=seqs[rep-1];R.update(arch=arch,rep=rep,sequence=sequence);prior.save()
    for code in sequence:run_case(cell,code,*PLAN["treatments"][code],image_g,image_f)
    ck("all_predeclared_cells",len(R["treatments"])==4 and all(r["pass"] and r["cleanup_pass"] for r in R["treatments"]))
    R["all_pass"]=True;prior.save()
if __name__=="__main__":
    try:main()
    except Exception as exc:
        R["failure_class"]=type(exc).__name__;prior.save()
        print(type(exc).__name__,file=sys.stderr);sys.exit(1)
