from concurrent.futures import ThreadPoolExecutor
import json
import secrets
import time
def sample(cell,state,endpoint,token,deadline,policy,baseline_instance):
    params={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"deadline-screen","version":"1"}}
    def worker(route):
        s=dict(state)
        if route=="projected":s["endpoint"]=endpoint
        status,r,session=cell.invoke(s,"initialize",1,token,params)
        if status!=200 or not r.get("result"):raise RuntimeError("session")
        cell.invoke(s,"notifications/initialized",2,token,{},session,True)
        rows=[]
        for i,offset in enumerate((-3,-1,.25,1,2)):
            target=deadline+offset
            while time.time()<target:time.sleep(min(.05,max(0,target-time.time())))
            nonce=secrets.token_hex(12);start=time.time_ns()
            status=None;ok=False;error=None;instance=None;admit=None
            try:
                status,r,_=cell.invoke(s,"tools/call",100+i,token,{"name":"storage_status","arguments":{"nonce":nonce}},session)
                content=r.get("result",{});d=json.loads(content["content"][0]["text"]) if content.get("content") else {}
                instance=d.get("instance");admit=d.get("admit_wall_ns")
                ok=(status==200 and content.get("isError") is not True and d.get("ok") is True
                    and d.get("nonce")==nonce and d.get("read_only") is True and d.get("role")=="storage"
                    and d.get("operation")=="status" and instance==baseline_instance
                    and d.get("deadline_policy")==policy and type(admit) is int)
                if not ok:error="denied_or_no_valid_result"
            except Exception as exc:error=type(exc).__name__
            rows.append({"nonce":nonce,"offset":offset,"phase":"pre" if offset<0 else "post",
                "started_ns":start,"finished_ns":time.time_ns(),"http":status,"ok":ok,
                "error":error,"instance":instance,"admit_wall_ns":admit})
        return {"route":route,"rows":rows}
    with ThreadPoolExecutor(max_workers=2) as pool:
        fs=[pool.submit(worker,x) for x in ("direct","projected")]
        return [f.result(timeout=100) for f in fs]
