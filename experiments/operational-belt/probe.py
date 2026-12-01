"""Independent synthetic-client probe for the real gateway and public upstreams."""
import argparse
import hashlib
import json
import os
import pathlib
import sys
import time
import urllib.request
import urllib.error

ROOT=pathlib.Path(os.environ["BELT_STATE"])
sys.path.insert(0,os.environ["ISSUER_HELPER"])
import make_issuer

GATEWAY="http://127.0.0.1:39200/mcp"
MANIFEST={"revision":"fixture-v1","owner":"fixture-owner","tenant":"fixture-tenant",
          "belts":{"client-a":["github_read_metadata"],"client-b":["openrouter_read_metadata"]},
          "provider_source":"e3a77ac1735ae9f2e30a8e068d06b4309c60c441"}
DIGEST=hashlib.sha256(json.dumps(MANIFEST,sort_keys=True,separators=(",",":")).encode()).hexdigest()

def prepare():
    ROOT.mkdir(mode=0o700,parents=True,exist_ok=True)
    os.chdir(ROOT)
    os.umask(0o077)
    make_issuer.main()
    def token(name,client,belt,**changes):
        now=int(time.time())
        p={"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client",
           "sub":"fixture-owner","tenant":"fixture-tenant","client_id":client,
           "belt":belt,"snapshot":DIGEST,"iat":now,"exp":now+600}
        p.update(changes)
        (ROOT/(name+".jwt")).write_text(make_issuer.sign(p))
    token("a","client-a","engineering")
    token("b","client-b","research")
    token("wrong-belt","client-a","research")
    token("wrong-tenant","client-a","engineering",tenant="other")
    token("stale","client-a","engineering",snapshot="0"*64)
    token("wrong-audience","client-a","engineering",aud="other")
    token("expired","client-a","engineering",exp=int(time.time())-600)
    # Private key and tokens stay on disposable runner. Only public JWK mounted.
    (ROOT/"jwks.json").chmod(0o644)
    config="""binds:
- port: 39200
  listeners:
  - routes:
    - matches:
      - path:
          exact: /mcp
      policies:
        mcpAuthentication:
          mode: strict
          issuer: https://issuer.invalid/m1
          audiences: [m1-synthetic-client]
          jwks:
            file: /keys/jwks.json
          resourceMetadata:
            resource: http://127.0.0.1:39200/mcp
            scopesSupported: [read:all]
            bearerMethodsSupported: [header]
        mcpAuthorization:
          rules:
          - 'jwt.sub == "fixture-owner" && jwt.tenant == "fixture-tenant" && jwt.snapshot == "__DIGEST__" && jwt.client_id == "client-a" && jwt.belt == "engineering" && mcp.tool.target == "github" && mcp.tool.name == "read_metadata"'
          - 'jwt.sub == "fixture-owner" && jwt.tenant == "fixture-tenant" && jwt.snapshot == "__DIGEST__" && jwt.client_id == "client-b" && jwt.belt == "research" && mcp.tool.target == "openrouter" && mcp.tool.name == "read_metadata"'
      backends:
      - mcp:
          targets:
          - name: github
            mcp:
              host: http://belt-github:8080/mcp
          - name: openrouter
            mcp:
              host: http://belt-openrouter:8080/mcp
""".replace("__DIGEST__",DIGEST)
    (ROOT/"config.yaml").write_text(config)
    (ROOT/"config.yaml").chmod(0o644)
    (ROOT/"snapshot.json").write_text(json.dumps(MANIFEST,sort_keys=True)+"\n")
    print("prepared synthetic snapshot",DIGEST)

def invoke(method,index,token=None,session=None,params=None):
    data={"jsonrpc":"2.0","id":index,"method":method}
    if params is not None:data["params"]=params
    headers={"Content-Type":"application/json","Accept":"application/json, text/event-stream",
             "MCP-Protocol-Version":"2025-06-18"}
    if token:headers["Authorization"]="Bearer "+token
    if session:headers["Mcp-Session-Id"]=session
    request=urllib.request.Request(GATEWAY,data=json.dumps(data).encode(),headers=headers)
    try:
        with urllib.request.urlopen(request,timeout=35) as response:
            raw=response.read(1<<20).decode()
            if "text/event-stream" in response.headers.get("Content-Type",""):
                raw=[x[5:] for x in raw.splitlines() if x.startswith("data:")][-1]
            return response.status,json.loads(raw),response.headers.get("Mcp-Session-Id") or session
    except urllib.error.HTTPError as error:
        return error.code,{},session

def health(details=False):
    counts={}
    for role,port in (("github",39101),("openrouter",39102)):
        with urllib.request.urlopen("http://127.0.0.1:"+str(port)+"/health",timeout=3) as r:
            x=json.load(r)
        assert x["ready"] is True and x["role"]==role
        counts[role]=({"calls":x["calls"],"rejects":x.get("rejects",0),"last_reject":x.get("last_reject")} if details else x["calls"])
    return counts

def denied(status,body):
    return status in (400,401,403,404) or (status==200 and
        ("error" in body or body.get("result",{}).get("isError") is True))

def test(phase,output):
    checks=[]
    receipt={"phase":phase,"source_sha":os.environ.get("QUALIFICATION_SHA"),
             "run_id":os.environ.get("GITHUB_RUN_ID"),"snapshot_digest":DIGEST,
             "gateway_image":os.environ["GATEWAY_IMAGE"],
             "provider_source":MANIFEST["provider_source"],"checks":checks,
             "provider_account_access":False,"inference_executed":False,"passed":False}
    def check(name,good,detail=None):
        checks.append({"name":name,"passed":bool(good),"detail":detail})
        if not good:raise AssertionError(name)
    init={"protocolVersion":"2025-06-18","capabilities":{},
          "clientInfo":{"name":"public-read-qualification","version":"1"}}
    def token(name):return (ROOT/(name+".jwt")).read_text()
    try:
        start=health()
        status,body,_=invoke("initialize",1,params=init)
        check("anonymous-denied",status in (401,403),{"http":status})
        for name in ("wrong-audience","expired"):
            status,body,_=invoke("initialize",2,token(name),params=init)
            check(name+"-denied",status in (401,403),{"http":status})
        for name,provider,other in (("a","github","openrouter"),("b","openrouter","github")):
            tok=token(name)
            status,body,session=invoke("initialize",3,tok,params=init)
            check(name+"-initialized",status==200 and "result" in body,{"http":status})
            status,body,session=invoke("tools/list",4,tok,session)
            names=sorted(x["name"] for x in body.get("result",{}).get("tools",[]))
            expected=provider+"_read_metadata"
            check(name+"-isolated-discovery",status==200 and names==[expected],{"names":names})
            before=health()
            status,body,session=invoke("tools/call",5,tok,session,{"name":other+"_read_metadata","arguments":{}})
            check(name+"-denied-before-upstream",health()==before)
            check(name+"-cross-tool-denied",denied(status,body),{"http":status})
            status,body,session=invoke("tools/call",6,tok,session,{"name":expected,"arguments":{}})
            result=body.get("result",{})
            detail={"gateway_http":status,"result_present":"result" in body,
                    "rpc_error_code":body.get("error",{}).get("code") if isinstance(body.get("error"),dict) else None,
                    "is_error":result.get("isError"),"upstreams":health(details=True)}
            try:
                payload=json.loads(result["content"][0]["text"])
                detail.update({k:payload[k] for k in ("status","http_status","provider","record_count","repository") if k in payload})
            except (KeyError,IndexError,TypeError,ValueError):
                payload={}
            check(name+"-actual-provider-read",status==200 and not result.get("isError",True)
                  and payload.get("provider")==provider and payload.get("http_status")==200
                  and payload.get("status")==("OBSERVED_PUBLIC_REPOSITORY" if provider=="github" else "OBSERVED_PUBLIC_CATALOG_PAGE"),detail)
            after=health()
            check(name+"-one-own-effect",after[provider]==before[provider]+1 and after[other]==before[other])
            before=health()
            status,body,session=invoke("tools/call",7,tok,session,{"name":expected,"arguments":{"url":"https://example.invalid"}})
            check(name+"-arbitrary-input-denied",denied(status,body),{"http":status})
            check(name+"-invalid-before-native-read",health()==before)
        for name in ("wrong-belt","wrong-tenant","stale"):
            before=health()
            tok=token(name)
            status,body,session=invoke("initialize",8,tok,params=init)
            if status in (401,403):
                check(name+"-denied",True,{"http":status})
            else:
                check(name+"-init",status==200 and "result" in body,{"http":status})
                status,body,session=invoke("tools/list",9,tok,session)
                check(name+"-list-denied",denied(status,body) or (status==200 and body.get("result",{}).get("tools")==[]),{"http":status})
                for provider in ("github","openrouter"):
                    status,body,session=invoke("tools/call",10,tok,session,{"name":provider+"_read_metadata","arguments":{}})
                    check(name+"-"+provider+"-denied",denied(status,body),{"http":status})
            check(name+"-no-native-effect",health()==before)
        end=health()
        check("exact-total-provider-reads",all(end[p]==start[p]+1 for p in start),{"delta":{p:end[p]-start[p] for p in start}})
        receipt["passed"]=True
    except Exception as e:
        # Never retain response bodies, headers, token strings or exception text.
        receipt["failure_type"]=type(e).__name__
    pathlib.Path(output).write_text(json.dumps(receipt,indent=2,sort_keys=True)+"\n")
    print(phase, "checks",sum(c["passed"] for c in checks),"/",len(checks),"passed",receipt["passed"])
    if not receipt["passed"]:
        print("last-check", checks[-1]["name"] if checks else "before-check")
    return 0 if receipt["passed"] else 1

if __name__=="__main__":
    p=argparse.ArgumentParser()
    p.add_argument("action",choices=("prepare","test"))
    p.add_argument("--phase",default="initial")
    p.add_argument("--output")
    a=p.parse_args()
    if a.action=="prepare":prepare()
    else:sys.exit(test(a.phase,a.output))
