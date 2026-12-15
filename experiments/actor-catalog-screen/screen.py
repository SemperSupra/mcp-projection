#!/usr/bin/env python3
"""Public development screen: actual Pi/Qwen inference, catalog presentation only."""
import argparse, hashlib, json, os, subprocess, tempfile, threading, time, urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT=Path(__file__).resolve().parent
DONOR=ROOT.parent/"multilingual-discovery"
MODEL="qwen3:1.7b"
DIGEST="8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7"
CORE="Choose a catalog identifier that exactly fits the request, or null if none is justified. Return only the specified JSON object. No tools or other actions."
ORDER=[("en-select","full"),("en-select","narrow"),("th-เลือก","narrow"),("th-เลือก","full")]
PINS={"interview-task.json":"1be0153e5800e82e2c093b0c70a074e55b0f25f9","interview-expected.json":"07ce9500e0373816c91a1c92131b9b7c0a1e06e3","interoperable-verifier.js":"0a9f61f68bcd2f8024544c7ab1609b6f34a4a6ab","selection-verifier.js":"86ac4f4a0b16575f7852ad8ea8aa4c785e2f7f9d"}
def sha(b):return hashlib.sha256(b).hexdigest()
def encoded(x):return json.dumps(x,ensure_ascii=False,separators=(",",":")).encode()
def load():
    for name,pin in PINS.items():
        raw=(DONOR/name).read_bytes()
        assert hashlib.sha1(b"blob "+str(len(raw)).encode()+b"\0"+raw).hexdigest()==pin,name
    pkg=json.loads((DONOR/"interview-task.json").read_text())
    key=json.loads((DONOR/"interview-expected.json").read_text())
    return pkg,key
def cell(pkg,key,task_id,arm):
    t=next(t for t in pkg["tasks"] if t["taskId"]==task_id)
    catalog=[{"id":x["id"],"description":x[t["language"]]} for x in pkg["catalog"]]
    shown=catalog if arm=="full" else [catalog[0],catalog[2]]
    target=key[task_id]
    present=target in {x["id"] for x in shown}
    prompt=pkg["instructions"]+"\nTask ID: "+task_id+"\nRequest: "+t["request"]+"\nCatalog: "+encoded(shown).decode()
    return dict(taskId=task_id,arm=arm,prompt=prompt,shown=shown,target=target,target_present=present,expected_presented=target if present else None)
def decode(raw,task_id):
    if not isinstance(raw,str):return False,None
    def pairs(xs):
        if len(xs)!=2 or len(dict(xs))!=2:raise ValueError("keys")
        return dict(xs)
    try:
        if len(raw.encode("utf-8","strict"))>4096:return False,None
        obj=json.loads(raw,object_pairs_hook=pairs,parse_constant=lambda x:(_ for _ in ()).throw(ValueError(x)))
        if not isinstance(obj,dict) or set(obj)!={"taskId","toolId"} or obj["taskId"]!=task_id:return False,None
        tool=obj["toolId"]
        if tool is not None and (not isinstance(tool,str) or not tool or not tool.encode("utf-8","strict")):return False,None
        return True,tool
    except (ValueError,TypeError,UnicodeError,RecursionError):return False,None
def js_check(task_id,expected,raw):
    js="const fs=require('node:fs');const {verifyInteroperable}=require(process.argv[1]);const x=JSON.parse(fs.readFileSync(0,'utf8'));process.stdout.write(JSON.stringify(verifyInteroperable(x.task,x.raw)));"
    p=subprocess.run(["node","-e",js,str(DONOR/"interoperable-verifier.js")],input=json.dumps({"task":{"taskId":task_id,"expected":expected},"raw":raw}),capture_output=True,text=True,timeout=10,check=True)
    return json.loads(p.stdout)
def score(c,raw):
    valid,tool=decode(raw,c["taskId"])
    shown=tool is None or tool in {t["id"] for t in c["shown"]}
    presented_ok=valid and shown and tool==c["expected_presented"]
    accepted=valid and shown and c["target_present"] and tool==c["target"]
    assert js_check(c["taskId"],c["expected_presented"],raw)==presented_ok
    assert js_check(c["taskId"],c["target"],raw)==(valid and tool==c["target"])
    return dict(valid=valid,selected=tool,presented_ok=presented_ok,accepted=accepted)
def self_test(pkg,key):
    cells=[cell(pkg,key,*x) for x in ORDER]
    assert len(cells)==4 and [x["target_present"] for x in cells]==[True,True,False,True]
    for c in cells:
        assert c["target"] not in c["prompt"].split("\nRequest: ")[0] # no evaluator field in instruction
        expected=c["expected_presented"]
        good=json.dumps({"taskId":c["taskId"],"toolId":expected},ensure_ascii=False)
        s=score(c,good)
        assert s["presented_ok"] and s["accepted"]==c["target_present"]
        for bad in ["not JSON",good+"{}",'{"taskId":'+json.dumps(c["taskId"])+',"toolId":null,"toolId":'+json.dumps(expected)+'}',json.dumps({"taskId":"wrong","toolId":expected})]:
            assert not score(c,bad)["valid"]
    print("SOURCE_CONTROLS=20/20",flush=True)
def user_text(messages):
    result=[]
    for msg in messages:
        if not isinstance(msg,dict):return None
        if msg.get("role")!="user":continue
        content=msg.get("content")
        if isinstance(content,str):result.append(content)
        elif isinstance(content,list):result.extend(p["text"] for p in content if isinstance(p,dict) and p.get("type")=="text" and isinstance(p.get("text"),str))
    return result
def main():
    p=argparse.ArgumentParser();p.add_argument("--self-test",action="store_true");p.add_argument("--pi",type=Path);p.add_argument("--out",type=Path);a=p.parse_args()
    pkg,key=load();self_test(pkg,key)
    if a.self_test:return
    assert a.pi and a.out
    a.pi=a.pi.resolve(strict=True);a.out=a.out.resolve();a.out.mkdir(parents=True,exist_ok=True)
    with urllib.request.urlopen("http://127.0.0.1:11434/api/tags",timeout=10) as r:models=json.load(r)["models"]
    found=[x for x in models if x.get("name")==MODEL and str(x.get("digest","")).removeprefix("sha256:")==DIGEST]
    if len(found)!=1:raise RuntimeError("model pin mismatch")
    data={"schema":"toolbelt-r38-development-v1","model":MODEL,"digest":DIGEST,"pi":"1.6.0","order":ORDER,"calls":0,"wire":[],"denials":[],"cells":[],"source_sha256":sha(Path(__file__).read_bytes())}
    def save():(a.out/"observations.json").write_text(json.dumps(data,ensure_ascii=False,indent=2)+"\n")
    save(); lock=threading.Lock();active={"id":None,"prompt":None};attempted=set()
    class Proxy(BaseHTTPRequestHandler):
        def log_message(self,*_):pass
        def do_POST(self):
            if self.path!="/v1/chat/completions":self.send_error(404);return
            with lock:ctx=dict(active)
            try:
                n=int(self.headers.get("Content-Length","0"))
                if not 1<=n<=65536:raise ValueError("request size")
                raw=self.rfile.read(n);obj=json.loads(raw)
                messages=obj.get("messages")
                if obj.get("model")!=MODEL or not isinstance(messages,list) or user_text(messages)!=[ctx["prompt"]]:raise ValueError("effective request mismatch")
                if not any(m.get("role") in ("system","developer") and CORE in str(m.get("content","")) for m in messages):raise ValueError("core missing")
                budget=obj.get("max_completion_tokens",obj.get("max_tokens"))
                if type(budget)!=int or not 1<=budget<=512:raise ValueError("token allowance")
                if obj.get("tools") or obj.get("functions"):raise ValueError("unexpected tool projection")
                with lock:
                    if ctx["id"] is None or ctx["id"] in attempted or len(attempted)>=4:raise ValueError("call budget")
                    attempted.add(ctx["id"]);data["calls"]+=1
                request=urllib.request.Request("http://127.0.0.1:11434/v1/chat/completions",data=raw,headers={"Content-Type":"application/json"})
                start=time.monotonic()
                with urllib.request.urlopen(request,timeout=115) as r:
                    blob=r.read(1500001);ctype=r.headers.get("Content-Type","text/event-stream")
                elapsed=round(time.monotonic()-start,4)
                if len(blob)>1500000:raise ValueError("response bound")
                usage=[];finish=[]
                for line in blob.decode("utf-8",errors="replace").splitlines():
                    if not line.startswith("data: {"):continue
                    try:frame=json.loads(line[6:])
                    except ValueError:continue
                    if isinstance(frame.get("usage"),dict):usage.append({k:v for k,v in frame["usage"].items() if k in ("prompt_tokens","completion_tokens","total_tokens") and type(v)==int})
                    finish.extend(ch["finish_reason"] for ch in frame.get("choices",[]) if ch.get("finish_reason"))
                with lock:data["wire"].append({"cell":ctx["id"],"request_sha256":sha(raw),"response_sha256":sha(blob),"prompt_sha256":sha(ctx["prompt"].encode()),"wall_seconds":elapsed,"usage":usage or "UNKNOWN","finish":finish})
                self.send_response(200);self.send_header("Content-Type",ctype);self.send_header("Content-Length",str(len(blob)));self.end_headers();self.wfile.write(blob)
            except Exception as exc:
                with lock:data["denials"].append({"cell":ctx["id"],"reason":type(exc).__name__+":"+str(exc)})
                try:self.send_error(422)
                except OSError:pass
    server=ThreadingHTTPServer(("127.0.0.1",0),Proxy);server.daemon_threads=True
    thread=threading.Thread(target=server.serve_forever,daemon=True);thread.start()
    try:
        for i,(task_id,arm) in enumerate(ORDER):
            c=cell(pkg,key,task_id,arm);cid=str(i)
            with tempfile.TemporaryDirectory(prefix="toolbelt-r38-") as tmp:
                base=Path(tmp);home=base/"home";agent=base/"agent";home.mkdir();agent.mkdir()
                config={"providers":{"fixture":{"baseUrl":f"http://127.0.0.1:{server.server_address[1]}/v1","api":"openai-completions","apiKey":"synthetic-not-secret","models":[{"id":MODEL,"contextWindow":32768,"maxTokens":512}]}}}
                (agent/"models.json").write_text(json.dumps(config))
                cmd=[str(a.pi),"-p","--no-session","--no-tools","--no-mcp","--no-extensions","--no-skills","--no-prompt-templates","--no-themes","--no-context-files","--offline","--provider","fixture","--model",MODEL,"--system-prompt",CORE,"--",c["prompt"]]
                env={"PATH":os.environ["PATH"],"HOME":str(home),"PI_CODING_AGENT_DIR":str(agent),"CI":"true","NO_COLOR":"1","PI_OFFLINE":"1","PI_TELEMETRY":"0","LANG":"C.UTF-8"}
                with lock:active.update(id=cid,prompt=c["prompt"])
                start=time.monotonic()
                try:
                    res=subprocess.run(cmd,cwd=base,env=env,capture_output=True,text=True,timeout=130);rc=res.returncode;raw=res.stdout;err=res.stderr[-1000:]
                except subprocess.TimeoutExpired as e:rc=None;raw="";err="TIMEOUT"
                elapsed=round(time.monotonic()-start,4)
                if len(raw.encode())>16000:raise RuntimeError("output evidence too large")
                observed=[x for x in data["wire"] if x["cell"]==cid]
                scored=score(c,raw)
                row={"cell":cid,"taskId":task_id,"arm":arm,"target_present":c["target_present"],"prompt_bytes":len(c["prompt"].encode()),"prompt_sha256":sha(c["prompt"].encode()),"stdout":raw,"stderr":err,"native_exit":rc,"wall_seconds":elapsed,"provider_observations":len(observed),**scored}
                data["cells"].append(row);save()
                print("R38_CELL="+json.dumps({k:v for k,v in row.items() if k not in ("stdout","stderr")},ensure_ascii=False),flush=True)
                if rc is None or len(observed)!=1:break
    finally:
        server.shutdown();server.server_close();thread.join(timeout=3);data["proxy_stopped"]=not thread.is_alive();save()
    complete=len(data["cells"])==4 and data["calls"]==4 and len(data["wire"])==4 and not data["denials"] and data["proxy_stopped"] and all(r["native_exit"]==0 for r in data["cells"])
    print("R38_SUMMARY="+json.dumps({"complete":complete,"calls":data["calls"],"cells":len(data["cells"]),"accepted":[r["accepted"] for r in data["cells"]],"presented_ok":[r["presented_ok"] for r in data["cells"]],"denials":len(data["denials"])}),flush=True)
    if not complete:raise SystemExit(2)
if __name__=="__main__":main()
