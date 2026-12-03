#!/usr/bin/env python3
"""Native process-death and contention experiment. No production effects."""
import hashlib
import json
import os
from pathlib import Path
import random
import signal
import stat
import subprocess as sp
import sys
import tempfile
import time
from unittest.mock import patch

sys.path.insert(0,str(Path(os.environ["LEASE_SOURCE"]).resolve().parent))
import lease
import transaction
PLAN=json.loads(Path(__file__).with_name("plan.json").read_text())

def docs_for(root):
    state={"schema":"synthetic-quadlet-lease/1","prefix":"tb-smoke-012345abcdef","engine":"podman",
           "port":39200,"issued_at":100,"expires_at":1000,"ttl":900,
           "fixture_image":lease.FIXTURE,"gateway_image":lease.IMAGE}
    return lease.render(root/"lease",state,101)

def worker(root,algorithm,fault,action):
    qdir=root/"units";docs=docs_for(root)
    def kill(count):
        if count==fault:os.kill(os.getpid(),signal.SIGKILL)
    try:
        if algorithm=="journal":
            result=transaction.rollback(root,qdir,docs) if action=="rollback" else transaction.publish(root,qdir,docs,kill)
        else:
            # Exercise the exact pinned predecessor, with injection after
            # context-manager close for each owned target. No replacement algorithm.
            original=Path.open
            count=0
            class Boundary:
                def __init__(self,stream):self.stream=stream
                def __enter__(self):return self.stream.__enter__()
                def __exit__(self,*args):
                    nonlocal count
                    r=self.stream.__exit__(*args)
                    if args[0] is None:count+=1;kill(count)
                    return r
            def wrapped(path,*args,**kwargs):
                stream=original(path,*args,**kwargs)
                mode=args[0] if args else kwargs.get("mode","r")
                return Boundary(stream) if path.parent==qdir and mode=="x" else stream
            owned=[]
            with patch.object(Path,"open",wrapped):
                status=lease.publish(qdir,docs,owned)
            result={"status":status,"created":len(owned),"verified":status=="CREATED"}
        print(json.dumps(result));return 0
    except (FileExistsError,transaction.Conflict):
        print(json.dumps({"status":"HOLD"}));return 3

def launch(root,algorithm,fault=0,action="publish"):
    return [sys.executable,str(Path(__file__).resolve()),"worker",str(root),algorithm,str(fault),action]
def invoke(root,algorithm,fault=0,action="publish"):
    start=time.perf_counter_ns()
    proc=sp.run(launch(root,algorithm,fault,action),capture_output=True,text=True,timeout=20)
    elapsed=(time.perf_counter_ns()-start)/1e9
    return {"returncode":proc.returncode,"seconds":elapsed,
            "result":json.loads(proc.stdout) if proc.stdout.strip() else None}
def snapshot(root):
    return {p.name:{"inode":p.stat().st_ino,"mtime_ns":p.stat().st_mtime_ns,"sha256":hashlib.sha256(p.read_bytes()).hexdigest()}
            for p in (root/"units").iterdir() if p.is_file() and not p.is_symlink()}
def exact(root):
    return all((root/"units"/name).is_file() and (root/"units"/name).read_text()==content for name,_,content in docs_for(root))
def owned(root):
    return all(transaction.same_inode(root/"journal"/name,root/"units"/name) for name,_,_ in docs_for(root))
def fresh(parent,name):
    root=parent/name;root.mkdir(mode=0o700);(root/"units").mkdir(mode=0o700)
    (root/"units"/"unrelated.txt").write_text("unrelated\n")
    return root

def main():
    if (os.getenv("GITHUB_ACTIONS"),os.getenv("RUNNER_ENVIRONMENT"),os.getenv("GITHUB_REPOSITORY"))!=("true","github-hosted","SemperSupra/mcp-projection"):
        raise RuntimeError("public disposable CI only")
    output=Path(sys.argv[1]);output.mkdir(exist_ok=True,parents=True)
    receipt={"schema":PLAN["schema"],"source":os.getenv("GITHUB_SHA"),"run":os.getenv("GITHUB_RUN_ID"),
             "arch":os.getenv("RUNNER_ARCH"),"cells":[],"controls":[],"all_pass":False}
    def save(): (output/"recovery.json").write_text(json.dumps(receipt,indent=2)+"\n")
    save()
    with tempfile.TemporaryDirectory(prefix="publication-doe-") as directory:
        parent=Path(directory)
        cases=[(a,b,r) for a in PLAN["factors"]["algorithm"] for b in PLAN["factors"]["fault_after_publish"]
               for r in range(1,PLAN["replicates_per_cell_per_architecture"]+1)]
        random.Random(1602+(0 if receipt["arch"]=="X64" else 1)).shuffle(cases)
        for i,(alg,boundary,rep) in enumerate(cases):
            root=fresh(parent,"case-"+str(i))
            first=invoke(root,alg,boundary)
            before=snapshot(root)
            recovered=invoke(root,alg)
            after=snapshot(root)
            repeat=invoke(root,alg)
            final=snapshot(root)
            before_files=len(before)-1
            if alg=="journal":
                passed=(first["returncode"]==-signal.SIGKILL and before_files==boundary
                        and recovered["returncode"]==0 and recovered["result"]["verified"] is True
                        and recovered["result"]["created"]==3-boundary and exact(root) and owned(root)
                        and repeat["result"]["status"]=="NOOP" and after==final
                        and all(after[n]==v for n,v in before.items()))
            else:
                passed=(first["returncode"]==-signal.SIGKILL and before_files==boundary
                        and recovered["returncode"]==3 and repeat["returncode"]==3
                        and before==after==final)
            receipt["cells"].append({"algorithm":alg,"boundary":boundary,"rep":rep,"first":first,
                "partial_count":before_files,"recovery":recovered,"repeat":repeat,
                "final_count":len(final)-1,"exact_complete":exact(root),
                "ownership_verified":alg=="journal" and owned(root),
                "unrelated_preserved":final["unrelated.txt"]==before["unrelated.txt"],"pass":passed})
            save()
        def control(name,passed,details):
            receipt["controls"].append({"name":name,"pass":bool(passed),"details":details});save()
        for alg in ("baseline","journal"):
            root=fresh(parent,"clean-"+alg)
            a=invoke(root,alg);before=snapshot(root);b=invoke(root,alg)
            control("clean_and_fresh_repeat_"+alg,a["returncode"]==0 and exact(root) and before==snapshot(root)
                    and (b["returncode"]==3 if alg=="baseline" else b["returncode"]==0 and b["result"]["status"]=="NOOP"),
                    {"initial":a,"repeat":b})
        root=fresh(parent,"foreign-same")
        name,_,content=docs_for(root)[0]
        (root/"units"/name).write_text(content);before=snapshot(root)
        a=invoke(root,"journal")
        control("foreign_same_content_rejected",a["returncode"]==3 and before==snapshot(root),a)
        root=fresh(parent,"compete")
        children=[sp.Popen(launch(root,"journal"),stdout=sp.PIPE,stderr=sp.PIPE,text=True) for _ in range(2)]
        results=[]
        for child in children:
            out,err=child.communicate(timeout=20)
            results.append({"returncode":child.returncode,"result":json.loads(out) if out.strip() else None})
        control("two_cooperating_publishers",all(r["returncode"]==0 for r in results)
                and sorted(r["result"]["created"] for r in results)==[0,3] and exact(root) and owned(root),results)
        root=fresh(parent,"rollback-foreign")
        a=invoke(root,"journal",1)
        name,_,content=docs_for(root)[1]
        (root/"units"/name).write_text(content);foreign=snapshot(root)[name]
        b=invoke(root,"journal");c=invoke(root,"journal",action="rollback")
        final=snapshot(root)
        control("partial_collision_and_owned_only_rollback",a["returncode"]==-signal.SIGKILL and b["returncode"]==3
                and c["returncode"]==0 and c["result"]["status"]=="HOLD_FOREIGN"
                and c["result"]["removed"]==1 and final.get(name)==foreign and set(final)=={name,"unrelated.txt"},
                {"initial":a,"recovery":b,"rollback":c})
    receipt["all_pass"]=(len(receipt["cells"])==18 and len(receipt["controls"])==5
        and all(x["pass"] and x["unrelated_preserved"] for x in receipt["cells"])
        and all(x["pass"] for x in receipt["controls"]))
    save()
    if not receipt["all_pass"]:raise RuntimeError("fault screen failed")

if __name__=="__main__":
    if sys.argv[1]=="worker":
        sys.exit(worker(Path(sys.argv[2]),sys.argv[3],int(sys.argv[4]),sys.argv[5]))
    main()
