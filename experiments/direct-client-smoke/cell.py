#!/usr/bin/env python3
"""Operate a disposable direct smoke cell; no platform or personal credentials.
Existing Agentgateway image and existing R5 fixture are reused.
The optional tunnel profile references externally authorized credentials only.
"""
import argparse, base64, hashlib, importlib.util, json, os, pathlib, re, secrets, shutil, subprocess as sp, sys, time, urllib.error, urllib.request, urllib.parse

IMAGE="cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
FIXTURE="toolbelt-direct-fixture:rdte"
def run(*a,**kw):return sp.run(a,check=True,text=True,capture_output=True,timeout=90,**kw).stdout.strip()
def engine(s,*args):return run(s["engine"],*args)
def quiet(s,*args):return sp.run([s["engine"],*args],stdout=sp.DEVNULL,stderr=sp.DEVNULL,timeout=30).returncode
def state(root):return json.loads((root/"cell.json").read_text())
def cleanup_call(s,*args):
    # Nonzero status and transport errors are UNKNOWN, never absence.
    try:
        p=sp.run([s["engine"],*args],capture_output=True,text=True,timeout=30)
        return p.stdout if p.returncode==0 else None
    except (OSError,ValueError,sp.TimeoutExpired):
        return None

def cleanup_inventory(s,network=False):
    args=("network","ls","--format","{{.Name}}") if network else ("ps","-a","--format","{{.Names}}")
    result=cleanup_call(s,*args)
    if result is None:return None
    # Successful complete name listing, including stopped containers.
    names=result.splitlines()
    if any(not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]*",n) for n in names):
        return None
    if len(set(names))!=len(names):return None
    return set(names)

def stop(root):
    s=state(root)
    if s.get("engine") not in ("docker","podman") or not re.fullmatch("tb-smoke-[0-9a-f]{12}",s.get("prefix","")):
        raise ValueError("unrecognized workcell")
    prefix=s["prefix"]
    before=cleanup_inventory(s)
    for role in ("gateway","fixture"):
        name=prefix+"-"+role
        # Do not infer identity or absence from a failed inspect, and never
        # remove an unowned same-name object.
        if before is not None and name in before:
            label=cleanup_call(s,"inspect","--format",'{{index .Config.Labels "toolbelt.fixture"}}',name)
            if label is not None and label.strip()==prefix:
                cleanup_call(s,"rm","-f",name)
    networks=cleanup_inventory(s,network=True)
    if networks is not None and prefix in networks:
        label=cleanup_call(s,"network","inspect","--format",'{{index .Labels "toolbelt.fixture"}}',prefix)
        if label is not None and label.strip()==prefix:
            cleanup_call(s,"network","rm",prefix)
    ready=cleanup_call(s,"info") is not None
    after=cleanup_inventory(s)
    after_networks=cleanup_inventory(s,network=True)
    absent={role:None if after is None else prefix+"-"+role not in after for role in ("gateway","fixture")}
    absent["network"]=None if after_networks is None else prefix not in after_networks
    removed=True
    for name in ("private.pem","token-alpha.txt","token-beta.txt","token-revoked.txt","token-wrong-audience.txt","token-wrong-issuer.txt","token-expired.txt","token-forged.txt","auth-header","tunnel.yaml"):
        try:(root/name).unlink(missing_ok=True)
        except OSError:removed=False
    out={"engine_ready":ready,"absent":absent,"fixture_credentials_removed":removed}
    (root/"cleanup.json").write_text(json.dumps(out)+"\n")
    print(json.dumps(out))
    if not ready or not all(v is True for v in absent.values()) or not removed:
        raise RuntimeError("cleanup not verified")
def start(root,kind,issuer,port,ttl):
    if not 60<=ttl<=1200 or not 1024<=port<=65535:raise ValueError("invalid fixture limits")
    root.mkdir(mode=0o700,parents=False,exist_ok=False)
    os.umask(0o077)
    prefix="tb-smoke-"+secrets.token_hex(6)
    s={"prefix":prefix,"engine":kind,"port":port,"expires_at":int(time.time())+ttl,"fixture_image":FIXTURE,"gateway_image":IMAGE}
    (root/"cell.json").write_text(json.dumps(s)+"\n")
    try:
        # Exact existing fixture issuer helper, not a production user identity.
        spec=importlib.util.spec_from_file_location("fixture_issuer",issuer);mod=importlib.util.module_from_spec(spec);spec.loader.exec_module(mod)
        old=os.getcwd();os.chdir(root)
        try:
            mod.main()
            now=int(time.time())
            claims={"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client","sub":"alpha","iat":now,"exp":now+ttl,"cell":prefix}
            (root/"token-alpha.txt").write_text(mod.sign(claims))
            (root/"token-beta.txt").write_text(mod.sign(dict(claims,sub="beta")))
            (root/"auth-header").write_text("Bearer "+(root/"token-alpha.txt").read_text())
            # No additional token issuance after starting this lease.
            (root/"private.pem").unlink()
        finally:os.chdir(old)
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
            resource: http://127.0.0.1:__PORT__/mcp
            scopesSupported: [fixture]
            bearerMethodsSupported: [header]
        mcpAuthorization:
          rules:
          - 'jwt.sub == "alpha" && jwt.cell == "__CELL__" && mcp.tool.target == "storage" && (mcp.tool.name == "status" || mcp.tool.name == "copy_fixture")'
          - 'jwt.sub == "alpha" && jwt.cell == "__CELL__" && mcp.tool.target == "shell" && (mcp.tool.name == "status" || mcp.tool.name == "pty_fixture")'
      backends:
      - mcp:
          targets:
          - name: storage
            mcp:
              host: http://fixture:8080/storage/mcp
          - name: shell
            mcp:
              host: http://fixture:8080/shell/mcp
""".replace("__CELL__",prefix).replace("__PORT__",str(port))
        (root/"config.yaml").write_text(config);(root/"config.yaml").chmod(0o644);(root/"jwks.json").chmod(0o644)
        label="toolbelt.fixture="+prefix
        engine(s,"network","create","--label",label,prefix)
        engine(s,"run","-d","--name",prefix+"-fixture","--label",label,"--network",prefix,"--network-alias","fixture","--init","--memory","768m","--cpus","1","--pids-limit","128","--security-opt","no-new-privileges","-e","DIRECT_FIXTURE_TTL="+str(ttl),FIXTURE)
        # A listener returning 401 proves gateway auth readiness, not upstream
        # readiness. Wait for the actual native fixture boot and MCP init first.
        for _ in range(90):
            q=sp.run([kind,"exec",prefix+"-fixture","python3","-c","import json;from pathlib import Path;p=Path('/evidence/receipt.json');d=json.loads(p.read_text());assert any(x.get('name')=='direct_fixture_ready' and x.get('pass') for x in d['checks'])"],capture_output=True,timeout=5)
            if q.returncode==0:break
            live=sp.run([kind,"inspect","--format","{{.State.Running}}",prefix+"-fixture"],capture_output=True,text=True)
            if live.returncode!=0 or live.stdout.strip()!="true":
                # Only a narrow stage/failure class, no logs or raw arguments.
                p=sp.run([kind,"cp",prefix+"-fixture:/evidence/receipt.json",str(root/"startup-receipt.json")],capture_output=True)
                if p.returncode==0:
                    d=json.loads((root/"startup-receipt.json").read_text())
                    summary={"phase":d.get("phase"),"native_step":d.get("native_step"),"failed":[x.get("name") for x in d.get("checks",[]) if not x.get("pass")]}
                    (root/"startup.json").write_text(json.dumps(summary)+"\n")
                    (root/"startup-receipt.json").unlink(missing_ok=True)
                raise RuntimeError("native fixture exited before readiness")
            time.sleep(.5)
        else:raise RuntimeError("native fixture readiness timeout")
        engine(s,"run","-d","--name",prefix+"-gateway","--label",label,"--network",prefix,"-p","127.0.0.1:"+str(port)+":39200","--read-only","--cap-drop","ALL","--security-opt","no-new-privileges","--memory","256m","--cpus","1","--pids-limit","64","--mount","type=bind,source="+str(root/"config.yaml")+",target=/config.yaml,readonly","--mount","type=bind,source="+str(root/"jwks.json")+",target=/keys/jwks.json,readonly",IMAGE,"-f","/config.yaml")
        # No tunnel or user credential in this start phase.
        for _ in range(90):
            try:
                status,_,_=invoke(s,"initialize",1,None,{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"anonymous-probe","version":"1"}})
                if status in (401,403):break
            except OSError:pass
            time.sleep(.5)
        else:raise RuntimeError("gateway did not enforce authentication")
        print(json.dumps({"state":str(root),"gateway":"http://127.0.0.1:"+str(port)+"/mcp","expires_at":s["expires_at"],"mode":"fixture only"}))
    except BaseException:
        try:stop(root)
        except Exception:pass
        raise
class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def invoke(s,method,i,token,params=None,session=None,notify=False):
    data={"jsonrpc":"2.0","method":method}
    if not notify:data["id"]=i
    if params is not None:data["params"]=params
    h={"Content-Type":"application/json","Accept":"application/json, text/event-stream","MCP-Protocol-Version":"2025-06-18"}
    if token:h["Authorization"]="Bearer "+token
    if session:h["Mcp-Session-Id"]=session
    endpoint=s.get("endpoint") or "http://127.0.0.1:"+str(s["port"])+"/mcp"
    u=urllib.parse.urlsplit(endpoint)
    if u.scheme!="http" or u.hostname!="127.0.0.1" or not u.port or u.username or u.password or u.query or u.fragment:raise ValueError("fixture endpoint must be loopback HTTP")
    request=urllib.request.Request(endpoint,data=json.dumps(data).encode(),headers=h)
    try:
        # Keep the fixture bearer on the validated local origin. Never use
        # ambient proxies, global openers, or follow HTTP redirects.
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect())
        with opener.open(request,timeout=30) as r:
            sess=r.headers.get("Mcp-Session-Id") or session
            if notify:return r.status,{},sess
            if "text/event-stream" in r.headers.get("Content-Type",""):
                for line in r:
                    if line.startswith(b"data:"):
                        obj=json.loads(line[5:])
                        if obj.get("id")==i:return r.status,obj,sess
                return r.status,{},sess
            return r.status,json.loads(r.read(1<<20)),sess
    except urllib.error.HTTPError as e:return e.code,{},session
def probe(root,endpoint=None):
    s=state(root)
    if endpoint:s["endpoint"]=endpoint
    token=(root/"token-alpha.txt").read_text();wrong=(root/"token-beta.txt").read_text()
    p={"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"local-qualification-client","version":"1"}}
    checks=[]
    def ck(name,ok,detail=None):
        checks.append({"name":name,"pass":bool(ok),"detail":detail});print(name,"PASS" if ok else "FAIL",flush=True)
        (root/"probe.json").write_text(json.dumps({"checks":checks,"source":os.environ.get("GITHUB_SHA"),"run":os.environ.get("GITHUB_RUN_ID")},indent=2)+"\n")
    st,_,_=invoke(s,"initialize",1,None,p);ck("anonymous_denied",st in (401,403))
    st,_,_=invoke(s,"initialize",1,"incorrect",p);ck("invalid_bearer_denied",st in (401,403))
    st,r,session=invoke(s,"initialize",1,token,p);ck("authorized_initialize",st==200 and bool(r.get("result")),{"http_status":st,"rpc_error_code":r.get("error",{}).get("code")})
    if not checks[-1]["pass"]:raise RuntimeError("initialize failed")
    invoke(s,"notifications/initialized",2,token,{},session,True)
    # Gateway may be listening before the fixture finishes native startup.
    for i in range(30):
        st,r,_=invoke(s,"tools/list",3+i,token,{},session)
        names={x["name"] for x in r.get("result",{}).get("tools",[])}
        if {"storage_status","storage_copy_fixture","shell_status","shell_pty_fixture"}<=names:break
        time.sleep(1)
    ck("two_upstream_discovery",names=={"storage_status","storage_copy_fixture","shell_status","shell_pty_fixture"},sorted(names))
    if not checks[-1]["pass"]:raise RuntimeError("fixture tool discovery failed")
    nonce=secrets.token_hex(12); receipts=[]
    def call(name,n,idx):
        st,r,_=invoke(s,"tools/call",idx,token,{"name":name,"arguments":{"nonce":n}},session)
        res=r.get("result",{});contents=res.get("content",[])
        try:data=json.loads(contents[0]["text"])
        except Exception:data={}
        return st==200 and not res.get("isError") and data.get("ok") is True,data
    for idx,name in enumerate(("storage_status","shell_status","storage_copy_fixture","shell_pty_fixture"),100):
        ok,d=call(name,nonce,idx);ck(name,ok and d.get("nonce")==nonce,d);receipts.append(d)
    ck("same_native_instance",len({d.get("instance") for d in receipts})==1 and bool(receipts[0].get("instance")))
    for idx,name in enumerate(("storage_copy_fixture","shell_pty_fixture"),110):
        ok,d=call(name,nonce,idx);ck(name+"_idempotent_replay",ok and d.get("replay") is True)
    st,r,_=invoke(s,"tools/call",120,token,{"name":"shell_pty_fixture","arguments":{"nonce":nonce,"command":"not-a-valid-field"}},session)
    ck("arbitrary_command_field_rejected",st>=400 or bool(r.get("error")) or r.get("result",{}).get("isError") is True)
    st,r,sess=invoke(s,"initialize",130,wrong,p)
    if st==200 and r.get("result"):
        invoke(s,"notifications/initialized",131,wrong,{},sess,True)
        st,r,_=invoke(s,"tools/list",132,wrong,{},sess);ck("unadmitted_principal_hidden",st>=400 or not r.get("result",{}).get("tools"))
        st,r,_=invoke(s,"tools/call",133,wrong,{"name":"storage_copy_fixture","arguments":{"nonce":nonce}},sess);ck("unadmitted_principal_denied",st>=400 or bool(r.get("error")) or r.get("result",{}).get("isError") is True)
    else:ck("unadmitted_principal_hidden",st in (401,403));ck("unadmitted_principal_denied",st in (401,403))
    # Independent host-side readback of minimized native witnesses.
    engine(s,"cp",s["prefix"]+"-fixture:/evidence/direct.jsonl",str(root/"native.jsonl"))
    obs=[json.loads(line) for line in (root/"native.jsonl").read_text().splitlines()]
    ck("native_witness_matches_calls",len(obs)==6 and all(x.get("ok") and x.get("nonce")==nonce for x in obs) and sum(x.get("replay") is True for x in obs)==2)
    if not all(c["pass"] for c in checks):raise RuntimeError("local gateway qualification failed")
def profile(root,tunnel):
    s=state(root)
    if time.time()>=s["expires_at"]:raise ValueError("expired fixture lease")
    if not re.fullmatch(r"tunnel_(?:[a-z0-9]{4}_)?[a-z0-9]{32}",tunnel):raise ValueError("provide actual separately admitted fixture tunnel ID")
    # Keep runtime key outside the file. The bearer is a dedicated fixture
    # machine lease, not an actual ChatGPT human identity or production grant.
    data={"control_plane":{"tunnel_id":tunnel,"api_key":"env:CONTROL_PLANE_API_KEY"},"log":{"level":"info"},"health":{"listen_addr":"127.0.0.1:0","url_file":str(root/"health-url")},"mcp":{"server_urls":[{"channel":"main","url":"http://127.0.0.1:"+str(s["port"])+"/mcp"}],"extra_headers":{"Authorization":"file:"+str(root/"auth-header")},"oauth_discovery":"disabled","max_concurrent_requests":2}}
    # JSON is a YAML subset accepted by YAML parsers.
    (root/"tunnel.yaml").write_text(json.dumps(data,indent=2)+"\n");(root/"tunnel.yaml").chmod(0o600)
    print(str(root/"tunnel.yaml"))
if __name__=="__main__":
    ap=argparse.ArgumentParser();ap.add_argument("action",choices=("start","probe","stop","profile"));ap.add_argument("state",type=pathlib.Path);ap.add_argument("--engine",choices=("docker","podman"),default="docker");ap.add_argument("--issuer",type=pathlib.Path);ap.add_argument("--port",type=int,default=39200);ap.add_argument("--ttl",type=int,default=900);ap.add_argument("--tunnel-id");a=ap.parse_args();root=a.state.resolve()
    if a.action=="start":
        if a.issuer is None:ap.error("exact fixture issuer source required")
        start(root,a.engine,a.issuer.resolve(),a.port,a.ttl)
    elif a.action=="probe":probe(root)
    elif a.action=="stop":stop(root)
    else:profile(root,a.tunnel_id or "")
