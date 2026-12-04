"""Preregistered workload × concurrency × transport screen, public synthetic fixture."""
from concurrent.futures import ThreadPoolExecutor
import json
import random
import secrets
import statistics
import threading
import time
from pathlib import Path

PLAN=json.loads(Path(__file__).with_name("plan.json").read_text())
def benchmark(cell,root,state,endpoint,out,arch,rep):
    if arch not in PLAN["architectures"] or not 1<=rep<=4:
        raise ValueError("unexpected planned block")
    seqs=list(PLAN["williams_sequences"])
    random.Random(PLAN["sequence_assignment_seed"]+(0 if arch=="X64" else 1)).shuffle(seqs)
    condition_sequence=seqs[rep-1]
    sequence=[]
    for code in condition_sequence:
        routes=("direct","tunnel") if (ord(code)-ord("A")+rep)%2==0 else ("tunnel","direct")
        sequence.extend((code,route) for route in routes)
    result={"schema":PLAN["schema"],"arch":arch,"rep":rep,"condition_sequence":condition_sequence,"sequence":sequence,
            "treatments":[],"native_correlated":False,"all_pass":False}
    path=out/"measurements.json"
    def save():path.write_text(json.dumps(result,indent=2)+"\n")
    save()
    expected={}
    token=(root/"token-alpha.txt").read_text()
    params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"factorial-screen","version":"1"}}
    def worker(workload,transport,concurrency,index,barrier):
        s=dict(state)
        if transport=="tunnel":s["endpoint"]=endpoint
        observations=[]
        try:
            status,r,session=cell.invoke(s,"initialize",1,token,params)
            if status!=200 or not r.get("result"):raise RuntimeError("initialize")
            status,_,_=cell.invoke(s,"notifications/initialized",2,token,{},session,True)
            if status not in (200,202,204):raise RuntimeError("notification")
            def call(i,warmup):
                nonce=secrets.token_hex(12)
                start=time.perf_counter_ns()
                ok=False;err=None;instance=None;digest=None;identity=None;status=None
                try:
                    status,r,_=cell.invoke(s,"tools/call",100+i,token,{"name":workload+"_status","arguments":{"nonce":nonce}},session)
                    res=r.get("result",{})
                    d=json.loads(res["content"][0]["text"])
                    ok=(status==200 and res.get("isError") is not True and d.get("ok") is True
                        and d.get("nonce")==nonce and d.get("read_only") is True
                        and d.get("role")==workload and d.get("operation")=="status"
                        and bool(d.get("instance")) and (bool(d.get("sha256")) if workload=="storage" else d.get("identity")=="fixture-only"))
                    instance=d.get("instance");digest=d.get("sha256");identity=d.get("identity")
                    if not ok:err="response_mismatch"
                except Exception as exc:err=type(exc).__name__
                finish=time.perf_counter_ns()
                observations.append({"worker":index,"ordinal":i,"warmup":warmup,"nonce":nonce,
                    "start_ns":start,"end_ns":finish,"latency_ms":(finish-start)/1e6,
                    "http":status,"ok":ok,"error":err,"instance":instance,"sha256":digest,"identity":identity,"workload":workload})
            call(0,True)
            barrier.wait(timeout=45)
            for i in range(1,PLAN["timed_calls_per_treatment"]//concurrency+1):call(i,False)
            return {"worker":index,"observations":observations}
        except Exception as exc:
            barrier.abort()
            return {"worker":index,"observations":observations,"worker_error":type(exc).__name__}
    try:
        for code,transport in sequence:
            workload,concurrency=PLAN["conditions"][code]
            barrier=threading.Barrier(concurrency)
            with ThreadPoolExecutor(max_workers=concurrency) as pool:
                tasks=[pool.submit(worker,workload,transport,concurrency,i,barrier) for i in range(concurrency)]
                workers=[t.result(timeout=240) for t in tasks]
            rows=[r for w in workers for r in w["observations"]]
            timed=[r for r in rows if not r["warmup"]]
            ok=[r for r in timed if r["ok"]]
            for r in rows:
                if r["nonce"] in expected:raise RuntimeError("duplicate nonce")
                expected[r["nonce"]]=r
            span=(max(r["end_ns"] for r in timed)-min(r["start_ns"] for r in timed))/1e9 if timed else None
            valid=(len(timed)==PLAN["timed_calls_per_treatment"] and len(rows)==len(timed)+concurrency
                and all(r["ok"] for r in rows) and not any("worker_error" in w for w in workers))
            result["treatments"].append({"code":code+"-"+transport,"workload":workload,"transport":transport,"concurrency":concurrency,
                "workers":workers,"timed_attempts":len(timed),"successes":len(ok),"span_seconds":span,
                "p50_ms":statistics.median(r["latency_ms"] for r in ok) if ok else None,
                "goodput_per_s":len(ok)/span if span else None,"valid":valid})
            save()
        cell.engine(state,"cp",state["prefix"]+"-fixture:/evidence/direct.jsonl",str(root/"benchmark-native.jsonl"))
        raw=(root/"benchmark-native.jsonl").read_bytes()
        (out/"benchmark-native.jsonl").write_bytes(raw)
        native=[json.loads(line) for line in raw.splitlines()]
        # Prior full qualification probe produces exactly six witness rows.
        baseline=[json.loads(line) for line in (out/"native.jsonl").read_text().splitlines()]
        observed=native[len(baseline):]
        result["native_correlated"]=(native[:len(baseline)]==baseline and len(observed)==len(expected)
            and len({r.get("nonce") for r in observed})==len(expected)
            and all(r.get("nonce") in expected and r.get("ok") is True
                and r.get("instance")==expected[r["nonce"]]["instance"]
                and r.get("sha256")==expected[r["nonce"]]["sha256"]
                and r.get("identity")==expected[r["nonce"]]["identity"]
                and r.get("role")==expected[r["nonce"]]["workload"] and r.get("operation")=="status" and r.get("read_only") is True
                for r in observed)
            and len({r["instance"] for r in native})==1)
        result["all_pass"]=len(result["treatments"])==8 and all(t["valid"] for t in result["treatments"]) and result["native_correlated"]
        save()
        if not result["all_pass"]:raise RuntimeError("factorial correctness gate")
        return raw
    except Exception as exc:
        result["failure_class"]=type(exc).__name__;save();raise
