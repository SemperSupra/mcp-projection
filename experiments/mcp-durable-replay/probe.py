#!/usr/bin/env python3
"""Collect actual child-crash, MCP and raw filesystem observations; no self-score."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import select
import signal
import stat
import subprocess
import sys
import time
import urllib.error
import urllib.request

CASES = (
 "nominal", "restart-exact-replay", "crash-before-temp", "crash-after-temp-fsync",
 "crash-after-link", "crash-before-response", "conflicting-replay", "wrong-context-replay",
 "wrong-principal-replay", "revoked-restart-replay", "revoked-restart-new-op",
 "replaced-restart-stale", "replaced-restart-conflict", "fresh-after-replacement",
 "missing-state", "corrupt-state", "corrupt-target", "mismatched-orphan",
 "simultaneous-retry", "unrelated-fresh-after-restart",
)
ARGS = {"op":"op1", "value":"one", "generation":1, "incarnation":"resource1", "principal":"alpha", "context":"context-a2"}
INITIAL = {"allowed":True, "generation":1, "incarnation":"resource1"}
SEQ = itertools.count(1)


def canonical(value):
 return json.dumps(value, sort_keys=True, separators=(",",":")).encode()


def post(url, value):
 request=urllib.request.Request(url, data=json.dumps(value).encode(), headers={"Content-Type":"application/json"})
 try:
  with urllib.request.urlopen(request, timeout=15) as response:
   return response.status,json.load(response)
 except urllib.error.HTTPError as error:
  return error.code,json.loads(error.read())


def direct_rpc(method, i, token, params=None, name=None):
 target=params.get("name","writectx_echo") if params else "writectx_echo"
 port={"readctx":39101,"writectx":39102,"otherctx":39103}[target.split("_")[0]]
 p=dict(params or {})
 if "name" in p:p["name"]="echo"
 return post("http://127.0.0.1:%s/mcp"%port, {"jsonrpc":"2.0","id":i,"method":method,"params":p})


def normalize(status, body):
 result=body.get("result",{})
 try:native=json.loads(result["content"][0]["text"])
 except (ValueError,TypeError,KeyError,IndexError):native={}
 return {"http":status,"outcome":native.get("outcome"),"allowed":status==200 and result.get("isError") is False and native.get("ok") is True,"native_context":native.get("context"),"rpc_error":"error" in body,"raw":body}


def inventory(directory):
 entries=[]
 for path in sorted((directory/"effects").iterdir()):
  st=path.lstat();kind="regular" if stat.S_ISREG(st.st_mode) else "symlink" if stat.S_ISLNK(st.st_mode) else "other"
  data=path.read_bytes() if kind=="regular" else b""
  entries.append({"name":path.name,"kind":kind,"bytes":data.decode(errors="replace"),"sha256":hashlib.sha256(data).hexdigest(),"inode":st.st_ino,"nlink":st.st_nlink})
 state=directory/"state.json"
 raw=state.read_bytes() if state.is_file() else None
 return {"files":entries,"state_bytes":raw.decode() if raw is not None else None,"state_sha256":hashlib.sha256(raw).hexdigest() if raw is not None else None}


def main():
 parser=argparse.ArgumentParser()
 parser.add_argument("output",type=Path)
 parser.add_argument("--donor",type=Path,required=True)
 parser.add_argument("--direct-local",action="store_true")
 options=parser.parse_args()
 root=Path(os.environ["SYNTHETIC_CELL_ROOT"])/"replay-cells";root.mkdir()
 invoke=direct_rpc
 tokens={"write":"","read":"","other":""}
 if not options.direct_local:
  from modern_mcp import rpc
  import make_issuer
  invoke=rpc;now=int(time.time())
  for key,sub,belt,context in (("write","alpha","write","context-a2"),("read","alpha","read","context-a1"),("other","beta","other","context-b1")):
   tokens[key]=make_issuer.sign({"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client","sub":sub,"belt":belt,"client_id":context,"iat":now,"exp":now+600})
 report={"schema":"generic-mcp-durable-replay/1","transport":"direct-local-preflight" if options.direct_local else "pinned-agentgateway-sessionless","arch":platform.machine(),"python":platform.python_version(),"cases":[],"errors":[]}

 def call(args, key="write", target="writectx_echo"):
  try:
   status,body=invoke("tools/call",next(SEQ),tokens[key],{"name":target,"arguments":args},name=target)
   return {**normalize(status,body),"arguments":args,"target":target}
  except (OSError,ValueError,RuntimeError) as error:
   return {"http":None,"outcome":None,"allowed":False,"native_context":None,"rpc_error":False,"transport_error":type(error).__name__,"arguments":args,"target":target}

 def readers():
  return {key:call({"text":"read"},key,target) for key,target in (("read","readctx_echo"),("other","otherctx_echo"))}

 def control(action):
  code,value=post("http://127.0.0.1:39102/control",{"action":action})
  if code!=200 or value.get("ok") is not True:raise RuntimeError("control failed")
  return value

 def start(directory,mode,phase,row):
  log=(directory/("process-%s.log"%len(row["processes"]))).open("w")
  command=[sys.executable,str(Path(__file__).with_name("fixture.py")),"--donor",str(options.donor.resolve()),"--directory",str(directory),"--mode",mode,"--crash",phase]
  process=subprocess.Popen(command,stdout=subprocess.PIPE,stderr=log,text=True)
  if not select.select([process.stdout],[],[],8)[0]:
   process.kill();process.wait();raise RuntimeError("child readiness timeout")
  line=process.stdout.readline()
  if not line:raise RuntimeError("child exited before ready: "+(directory/("process-%s.log"%len(row["processes"]))).read_text()[-800:])
  ready=json.loads(line)
  if ready.get("pid")!=process.pid or ready.get("ready") is not True:raise RuntimeError("bad readiness")
  row["processes"].append({"pid":process.pid,"ready":ready,"phase":phase})
  return process,log

 def stop(process,log,row):
  if process.poll() is None:process.kill()
  code=process.wait(timeout=8);row["processes"][-1]["exit"]=code
  process.stdout.close();log.close()

 def run_case(mode,name):
  directory=root/(mode+"-"+name);directory.mkdir();(directory/"effects").mkdir()
  (directory/"state.json").write_bytes(canonical(INITIAL))
  phase=name.removeprefix("crash-") if name.startswith("crash-") else "after-temp-fsync" if name=="mismatched-orphan" else "after-link" if name=="simultaneous-retry" else "none"
  row={"mode":mode,"name":name,"phase":phase,"processes":[],"pre_requests":[],"requests":[],"initial":inventory(directory),"reads_before":readers()}
  process,log=start(directory,mode,phase,row)
  try:
   if phase!="none":
    with ThreadPoolExecutor(max_workers=1) as pool:
     pending=pool.submit(call,dict(ARGS))
     deadline=time.monotonic()+8;status=None
     while time.monotonic()<deadline:
      marker=directory/"crash-barrier.json"
      if marker.exists():
       status=Path("/proc/%s/status"%process.pid).read_text()
       if any(line.startswith("State:") and "T" in line for line in status.splitlines()):break
      if process.poll() is not None:raise RuntimeError("crash child exited early")
      time.sleep(.01)
     else:raise RuntimeError("deterministic crash barrier timeout")
     row["crash"]={"marker":json.loads(marker.read_text()),"native_state":next(line for line in status.splitlines() if line.startswith("State:"))}
     row["at_crash"]=inventory(directory)
     stop(process,log,row)
     row["crash_request"]=pending.result(timeout=16)
   elif name=="nominal":
    row["before_retry"]=inventory(directory)
    row["requests"].append(call(dict(ARGS)))
   else:
    row["pre_requests"].append(call(dict(ARGS)))
    if name.startswith("revoked-"):row["control_ack"]=control("revoke")
    if name.startswith("replaced-") or name=="fresh-after-replacement":row["control_ack"]=control("replace")
    stop(process,log,row)
   if name!="nominal":
    row["before_restart"]=inventory(directory)
    row["reads_while_down"]=readers()
    if name=="missing-state":(directory/"state.json").unlink()
    if name=="corrupt-state":(directory/"state.json").write_bytes(b'{"allowed":true,"allowed":false')
    if name=="corrupt-target":(directory/"effects"/"op1.json").write_bytes(b'{"op":"op1"')
    if name=="mismatched-orphan":(directory/"effects"/"op1.tmp").write_bytes(canonical({**ARGS,"value":"two"}))
    process,log=start(directory,mode,"none",row)
    row["before_retry"]=inventory(directory)
    request=dict(ARGS)
    if name=="conflicting-replay":request["value"]="two"
    if name=="wrong-context-replay":request["context"]="context-a1"
    if name=="wrong-principal-replay":request["principal"]="beta"
    if name in ("revoked-restart-new-op","unrelated-fresh-after-restart","missing-state","corrupt-state"):request["op"]="op2"
    if name in ("replaced-restart-conflict","fresh-after-replacement"):request["incarnation"]="resource2"
    if name=="fresh-after-replacement":request["op"]="op2"
    if name=="simultaneous-retry":
     control("pair")
     with ThreadPoolExecutor(max_workers=2) as pool:
      futures=[pool.submit(call,request) for _ in range(2)]
      row["requests"]=[future.result(timeout=16) for future in futures]
    else:row["requests"].append(call(request))
   row["reads_after"]=readers()
   row["resource_observation"]=control("observe")
   stop(process,log,row)
   row["after"]=inventory(directory)
  finally:
   if process.poll() is None:stop(process,log,row)
  return row

 try:
  for mode in ("original-reopen","restored"):
   for name in CASES:
    report["cases"].append(run_case(mode,name))
 except Exception as error:
  report["errors"].append({"type":type(error).__name__,"message":str(error),"case":name,"mode":mode})
 options.output.write_text(json.dumps(report,indent=2,sort_keys=True,allow_nan=False)+"\n")
 return 1 if report["errors"] else 0

if __name__=="__main__":raise SystemExit(main())
