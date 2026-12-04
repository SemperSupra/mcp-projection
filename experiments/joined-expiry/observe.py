"""Bounded read-only observations around the native deadline."""
from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import time

def sample(cell,state,endpoint,token,deadline,mode,baseline_instance):
    params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"deadline-screen","version":"1"}}
    def worker(route):
        s=dict(state)
        if route=="projected":s["endpoint"]=endpoint
        status,r,session=cell.invoke(s,"initialize",1,token,params)
        if status!=200 or not r.get("result"):raise RuntimeError("session")
        cell.invoke(s,"notifications/initialized",2,token,{},session,True)
        rows=[]
        def one(i,phase):
            nonce=secrets.token_hex(12);start=time.time();status=None;ok=False;err=None;instance=None
            try:
                status,r,_=cell.invoke(s,"tools/call",100+i,token,{"name":"storage_status","arguments":{"nonce":nonce}},session)
                content=r.get("result",{});d=json.loads(content["content"][0]["text"]) if content.get("content") else {}
                instance=d.get("instance")
                ok=(status==200 and content.get("isError") is not True and d.get("ok") is True
                    and d.get("nonce")==nonce and d.get("read_only") is True and d.get("role")=="storage"
                    and d.get("operation")=="status" and instance==baseline_instance)
                if not ok:err="denial_or_no_valid_result"
            except Exception as exc:err=type(exc).__name__
            rows.append({"nonce":nonce,"phase":phase,"started":start,"finished":time.time(),"http":status,
                         "ok":ok,"error":err,"instance":instance})
        one(0,"preflight")
        target=deadline-3 if mode=="active" else deadline+.1
        while time.time()<target:time.sleep(min(.1,target-time.time()) if target>time.time() else 0)
        if mode=="idle":one(1,"deadline")
        else:
            i=1
            while time.time()<deadline+6 and i<=40:
                one(i,"deadline");i+=1
                time.sleep(.25)
        return {"route":route,"rows":rows}
    with ThreadPoolExecutor(max_workers=2) as pool:
        fs=[pool.submit(worker,x) for x in ("direct","projected")]
        return [f.result(timeout=150) for f in fs]
