#!/usr/bin/env python3
"""Reuse public donor's signed issuer and actual sessionless client."""
import hashlib
import json
import os
from pathlib import Path
import platform
import sys
import time
import make_issuer
from modern_mcp import rpc

def main():
    root = Path(os.environ["SYNTHETIC_CELL_ROOT"])
    out = Path(sys.argv[1])
    rows = []
    seq = 0
    def signed(sub,belt,client):
        now=int(time.time())
        return make_issuer.sign({"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client","sub":sub,"belt":belt,"client_id":client,"iat":now,"exp":now+600})
    a=signed("alpha","read","context-a1")
    b=signed("alpha","write","context-a2")
    c=signed("beta","other","context-b1")
    wrong=signed("beta","write","context-a2")
    wrong_client=signed("alpha","write","context-a1")
    prefix,sig=b.rsplit(".",1)
    forged=prefix+"."+("A" if sig[0]!="A" else "B")+sig[1:]
    def count():
        return len(list((root/"effects").glob("*.json")))
    def last_native(ctx):
        p=root/(ctx+".jsonl")
        return len(p.read_text().splitlines()) if p.exists() else 0
    def list_tools(token):
        nonlocal seq
        seq+=1
        status,obj=rpc("tools/list",seq,token)
        return status,sorted(t["name"] for t in obj.get("result",{}).get("tools",[]))
    def check(name,passed,**details):
        rows.append({"name":name,"passed":bool(passed),**details})
    def listing(name,token,expected):
        status,names=list_tools(token)
        check(name,status==200 and names==expected,http=status,names=names)
    def call(name,token,target,args,expected,expected_count,override=None,expect_native=None):
        nonlocal seq
        seq+=1
        before=last_native("writectx")
        status,obj=rpc("tools/call",seq,token,{"name":target,"arguments":args},name=override or target)
        result=obj.get("result",{})
        native={}
        try:
            native=json.loads(result["content"][0]["text"])
        except (KeyError,IndexError,TypeError,ValueError):
            pass
        ok=status==200 and result.get("isError") is False and native.get("ok") is True
        outcome=native.get("outcome")
        good=(ok and outcome==expected) if expected in ("READ","CREATED","REPLAY") else (not ok)
        delta=last_native("writectx")-before
        if expect_native is not None:
            good=good and delta==expect_native
        if expected in ("REVOKED","CONFLICT"):
            good=good and outcome==expected
        check(name,good and count()==expected_count,http=status,allowed=ok,outcome=outcome,
              effects=count(),write_native_delta=delta)
    try:
        listing("a1-list",a,["readctx_echo"])
        listing("a2-list",b,["writectx_echo"])
        listing("b1-list",c,["otherctx_echo"])
        call("a1-read",a,"readctx_echo",{"text":"read"},"READ",0)
        call("b1-read",c,"otherctx_echo",{"text":"read"},"READ",0)
        op={"op":"op1","value":"one"}
        call("a2-write",b,"writectx_echo",op,"CREATED",1,expect_native=1)
        call("a1-cross-write",a,"writectx_echo",{"op":"op2","value":"one"},"DENY",1,expect_native=0)
        call("b1-cross-write",c,"writectx_echo",{"op":"op2","value":"one"},"DENY",1,expect_native=0)
        call("wrong-principal-binding",wrong,"writectx_echo",{"op":"op2","value":"one"},"DENY",1,expect_native=0)
        call("wrong-client-binding",wrong_client,"writectx_echo",{"op":"op2","value":"one"},"DENY",1,expect_native=0)
        call("forged-token",forged,"writectx_echo",{"op":"op2","value":"one"},"DENY",1,expect_native=0)
        call("mismatched-header",b,"writectx_echo",{"op":"op2","value":"one"},"DENY",1,override="readctx_echo",expect_native=0)
        call("exact-replay",b,"writectx_echo",op,"REPLAY",1,expect_native=1)
        call("conflicting-replay",b,"writectx_echo",{"op":"op1","value":"two"},"CONFLICT",1,expect_native=1)
        # Only the harness changes the current resource-native grant. The
        # exact same signed token, previously observed tool name and client
        # context remain unchanged.
        tmp=root/"grants.tmp"
        tmp.write_text(json.dumps({"readctx":True,"writectx":False,"otherctx":True}))
        os.replace(tmp,root/"grants.json")
        code,names=list_tools(b)
        check("post-revoke-discovery-observed",code==200 and names in (["writectx_echo"],[]),http=code,names=names)
        call("revoked-old-token",b,"writectx_echo",{"op":"op2","value":"one"},"REVOKED",1,expect_native=1)
        call("revoked-replay",b,"writectx_echo",op,"REVOKED",1,expect_native=1)
        call("a1-still-readable",a,"readctx_echo",{"text":"read"},"READ",1)
        call("b1-still-readable",c,"otherctx_echo",{"text":"read"},"READ",1)
        files=list((root/"effects").glob("*"))
        expected=json.dumps(op,sort_keys=True).encode()
        check("independent-effect-inventory",len(files)==1 and files[0].name=="op1.json" and files[0].read_bytes()==expected,
              files=sorted(p.name for p in files),digest=hashlib.sha256(expected).hexdigest())
    finally:
        native={}
        for ctx in ("readctx","writectx","otherctx"):
            path=root/(ctx+".jsonl")
            native[ctx]=[json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []
        report={"schema":"generic-mcp-context-smoke/1","arch":platform.machine(),"python":platform.python_version(),"checks":rows,"native_observations":native,"passed":len(rows)==20 and all(x["passed"] for x in rows)}
        out.write_text(json.dumps(report,indent=2,sort_keys=True)+"\n")
    return 0 if report["passed"] else 1
if __name__=="__main__":
    sys.exit(main())
