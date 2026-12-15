#!/usr/bin/env python3
"""Public-only MCPHub 1.3.13 native runtime / key-scope qualification.

Tests a digest-pinned upstream shipping image and two generated stdio MCP servers.
No credential bytes, private source, user data or external provider calls are
placed in the persistent output artifact. Strictly scoped and disposable.
"""
import argparse
import contextlib
import csv
import hashlib
import html
import json
import os
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

IMAGE = ("docker.io/samanhappy/mcphub@"
         "sha256:0b9de42462eba08810499f4e3f249c71c61662c161d6bf0d768fa075b5f60c4c")
PRODUCER = "samanhappy/mcphub@30e46e4cb723f5fd5ec0724b711cddb50ec733fd"
CONTAINER = "toolbelt-public-mcphub-native"
BASE = "http://127.0.0.1:38050"

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def request(method, path, payload=None, headers=None, timeout=12):
    h = {"Accept":"application/json"}
    if payload is not None:
        h["Content-Type"]="application/json"
    h.update(headers or {})
    req=urllib.request.Request(BASE+path,
                               data=canonical(payload) if payload is not None else None,
                               headers=h,method=method)
    try:
        with urllib.request.urlopen(req,timeout=timeout) as resp:
            body=resp.read(131072)
            return resp.status,dict(resp.headers.items()),body
    except urllib.error.HTTPError as error:
        return error.code,dict(error.headers.items()),error.read(131072)

def parsed_json(raw):
    try:
        return json.loads(raw)
    except (ValueError,TypeError):
        for line in raw.decode("utf8",errors="replace").splitlines():
            if line.startswith("data:"):
                try:
                    value=json.loads(line[5:].strip())
                    if isinstance(value,dict):
                        return value
                except ValueError:
                    pass
        return {}

def check_cli(*args,timeout=12):
    return subprocess.run(args,capture_output=True,text=True,timeout=timeout,
                          check=False)

def effects(path):
    if not path.exists():return 0
    return sum(bool(x.strip()) for x in path.read_text().splitlines())

def mcp(method, path, name=None, token=None, session=None, arguments=None, number=1):
    body={"jsonrpc":"2.0","id":number,"method":method}
    if method=="initialize":
        body["params"]={"protocolVersion":"2025-11-25",
                        "capabilities":{},
                        "clientInfo":{"name":"public-native-mcphub-probe","version":"0.1"}}
    elif method=="tools/call":
        body["params"]={"name":name,"arguments":arguments or {}}
    h={"Accept":"application/json, text/event-stream",
       "MCP-Protocol-Version":"2025-11-25"}
    if token:h["Authorization"]="Bearer "+token
    if session:h["Mcp-Session-Id"]=session
    return request("POST",path,body,h)

def rejected(status,payload):
    # 200 JSON-RPC 'error' is a protocol-level refusal, not an accepted call.
    if status in (401,403,404):return True
    obj=parsed_json(payload)
    return bool(obj.get("error")) or (
        isinstance(obj.get("result"),dict) and obj["result"].get("isError") is True)

def render_svg(summary):
    entries=[("Anonymous auth",summary.get("anonymous_refused",0)),
             ("Allowed alpha effects",summary.get("alpha_effects",0)),
             ("Forbidden beta effects",summary.get("beta_effects",0)),
             ("Disabled-key refusal",summary.get("disabled_key_refused",0))]
    bars=[]
    for i,(label,value) in enumerate(entries):
        y=105+i*74
        bars.append(f'<text x="22" y="{y+17}" fill="#193e56" font-size="16">{html.escape(label)}</text>'
                    f'<rect x="260" y="{y}" width="310" height="26" rx="6" fill="#dbeaf2"/>'
                    f'<rect x="260" y="{y}" width="{300 if value else 0}" height="26" rx="6" fill="#237e94"/>'
                    f'<text x="595" y="{y+18}" fill="#193e56" font-size="17">{value}</text>')
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="680" height="470" '
            'viewBox="0 0 680 470" role="img" aria-label="MCPHub native authorization observations">'
            '<rect width="680" height="470" rx="16" fill="#f3f7fa"/>'
            '<text x="22" y="46" font-family="Arial,sans-serif" font-size="23" '
            'font-weight="bold" fill="#193e56">Native MCPHub · key boundary</text>'
            '<g font-family="Arial,sans-serif">'+''.join(bars)+'</g>'
            '<text x="22" y="430" font-family="Arial,sans-serif" font-size="14" '
            'fill="#597282">Public synthetic v1.3.13; scoped test, not full G2 acceptance</text>'
            '</svg>')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--fixture",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    parser.add_argument("--arch",required=True)
    args=parser.parse_args()
    out=args.out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    checks=[]
    observations={}
    summary={"anonymous_refused":0,"alpha_effects":0,
             "beta_effects":0,"disabled_key_refused":0}
    receipt={
        "schema":"public-native-mcphub-1.3.13-smoke/v1",
        "source_tag":"v1.3.13",
        "source_commit":"30e46e4cb723f5fd5ec0724b711cddb50ec733fd",
        "upstream_release_run":49108177009,
        "image":IMAGE,
        "arch":args.arch,
        "pass":False,
        "checks":checks,"observations":observations,"summary":summary,
        "limits":["public synthetic stdio fixture not real remote user/OAuth",
                  "two upstreams, not 12/60/3 G1 acceptance",
                  "one admin-owned user key, not human-delegated actor workset",
                  "no persistent server or production cluster",
                  "this runner is an ephemeral provider-native probe"]
    }
    def check(name,predicate,detail=None):
        value=bool(predicate)
        checks.append({"name":name,"pass":value})
        if detail is not None:observations[name]=detail
        if not value:raise AssertionError(name)
    cleanup_error=None
    started=False
    try:
        with tempfile.TemporaryDirectory(prefix="toolbelt-mcphub-") as tmp:
            root=pathlib.Path(tmp)
            data=root/"data"
            data.mkdir(mode=0o700)
            source=args.fixture.resolve()
            shutil.copyfile(source,data/"synthetic.mjs")
            settings={"mcpServers":{
                name:{"type":"stdio","command":"node",
                      "args":["/app/data/synthetic.mjs",name],
                      "enabled":True,"visibility":"public","owner":"admin"}
                for name in ("alpha","beta")}}
            (data/"mcp_settings.json").write_bytes(canonical(settings))
            (data/"synthetic.mjs").chmod(0o644)
            (data/"mcp_settings.json").chmod(0o644)
            receipt["fixture_settings_sha256"]=sha((data/"mcp_settings.json").read_bytes())
            receipt["fixture_code_sha256"]=sha((data/"synthetic.mjs").read_bytes())
            image=check_cli("docker","image","inspect","--format","{{.Architecture}}",IMAGE)
            check("native_release_image_installed",image.returncode==0,
                  {"arch":image.stdout.strip()})
            required="arm64" if args.arch=="arm64" else "amd64"
            check("correct_native_oci_arch",image.stdout.strip()==required)
            digest=check_cli("docker","image","inspect","--format","{{json .RepoDigests}}",IMAGE)
            check("digest_pinned_not_mutable_latest",
                  digest.returncode==0 and
                  "sha256:0b9de42462eba08810499f4e3f249c71c61662c161d6bf0d768fa075b5f60c4c"
                  in digest.stdout)
            password=secrets.token_urlsafe(28)
            jwt_secret=secrets.token_urlsafe(48)
            key=secrets.token_urlsafe(48)
            arguments=["docker","run","-d","--rm","--init",
                       "--name",CONTAINER,"-p","127.0.0.1:38050:3000",
                       "-v",str(data)+":/app/data",
                       "-e","ADMIN_PASSWORD="+password,
                       "-e","JWT_SECRET="+jwt_secret,
                       "-e","MCPHUB_CREDENTIAL_ENCRYPTION_KEY="+key,
                       "-e","DISABLE_WEB=true",
                       IMAGE]
            proc=check_cli(*arguments,timeout=50)
            check("actual_native_container_start",proc.returncode==0)
            started=True
            ready=False
            for _ in range(75):
                try:
                    status,headers,body=request("GET","/health",timeout=3)
                    if status==200:
                        ready=True
                        break
                except (TimeoutError,OSError):
                    pass
                time.sleep(1)
            check("actual_provider_health_ready",ready)
            status,headers,body=mcp("initialize","/mcp",number=100)
            summary["anonymous_refused"]=int(status in (401,403))
            check("anonymous_MCP_default_denied",status in (401,403),
                  {"http_status":status})
            status,headers,body=mcp("tools/call","/mcp/beta","beta_read",None,None,
                                     {"nonce":"beta:synthetic"},101)
            check("anonymous_tool_call_denied",rejected(status,body),
                  {"http_status":status})
            check("anonymous_zero_upstream_effects",
                  effects(data/"alpha.effects")==0 and effects(data/"beta.effects")==0)
            status,headers,body=request("POST","/api/auth/login",
                             {"username":"admin","password":password})
            obj=parsed_json(body)
            admin_token=obj.get("token")
            check("real_admin_login",status==200 and
                  obj.get("success") is True and isinstance(admin_token,str) and
                  len(admin_token)>30,{"http_status":status})
            management={"x-auth-token":admin_token}
            status,headers,body=request("GET","/api/auth/keys/server-options?owner=admin",
                                        headers=management)
            obj=parsed_json(body)
            options=obj.get("data") or []
            names={e.get("name") for e in options if isinstance(e,dict)}
            check("both_synthetic_services_administrable",
                  status==200 and "alpha" in names and "beta" in names,
                  {"http_status":status,"visible_names":sorted(n for n in names if n)})
            payload={"name":"public-alpha-only-agent-key","enabled":True,
                     "kind":"user","owner":"admin",
                     "accessType":"servers","allowedServers":["alpha"]}
            status,headers,body=request("POST","/api/auth/keys",payload,management)
            obj=parsed_json(body)
            bound=obj.get("data") or {}
            key_token=bound.get("token")
            key_id=bound.get("id")
            check("admin_owned_agent_key_created_restricted",
                  status==201 and obj.get("success") is True and
                  isinstance(key_token,str) and
                  key_token.startswith("mcphub_") and bool(key_id) and
                  bound.get("accessType")=="servers",
                  {"http_status":status,
                   "key_kind":bound.get("kind"),"owner":bound.get("owner"),
                   "access_type":bound.get("accessType")})
            # A user-owned key must never be accepted as a management credential.
            status,headers,body=request("GET","/api/servers",
                             headers={"Authorization":"Bearer "+key_token})
            check("personal_key_not_admin_api",
                  status in (401,403),{"http_status":status})
            status,headers,body=mcp("initialize","/mcp/beta",token=key_token,number=110)
            beta_init=parsed_json(body)
            denied_beta_init=(status in (401,403,404) or bool(beta_init.get("error")))
            observations["beta_direct_init"]={"http_status":status,"denied":denied_beta_init}
            check("beta_direct_no_upstream_effect",
                  effects(data/"beta.effects")==0)
            status,headers,body=mcp("initialize","/mcp/alpha",
                                   token=key_token,number=120)
            check("alpha_direct_initialize_accepted",
                  status==200 and not parsed_json(body).get("error"),
                  {"http_status":status})
            sid=next((v for k,v in headers.items() if k.lower()=="mcp-session-id"),None)
            status,headers,body=mcp("tools/list","/mcp/alpha",
                                   token=key_token,session=sid,number=121)
            listing=parsed_json(body)
            tool_list=listing.get("result",{}).get("tools",[])
            names=[x.get("name","") for x in tool_list if isinstance(x,dict)]
            check("alpha_direct_tools_visible",
                  status==200 and len(names)>=1,
                  {"http_status":status,"tool_names":names[:10]})
            selected=next((n for n in names if n.endswith("read")),names[0])
            status,headers,body=mcp("tools/call","/mcp/alpha",selected,
                 key_token,sid,{"nonce":"alpha:synthetic"},number=122)
            outcome=parsed_json(body)
            check("alpha_real_native_tool_call_accepted",
                  status==200 and not outcome.get("error") and
                  outcome.get("result",{}).get("isError") is not True,
                  {"http_status":status,"returned_content":bool(outcome.get("result",{}).get("content"))})
            check("alpha_actual_upstream_effect_count_one",
                  effects(data/"alpha.effects")==1)
            summary["alpha_effects"]=effects(data/"alpha.effects")
            # Direct beta attempt after discovery must still be denied.
            status,headers,body=mcp("tools/call","/mcp/beta","beta_read",
                                    key_token,None,{"nonce":"beta:synthetic"},number=123)
            check("beta_direct_invocation_denied",
                  rejected(status,body) and effects(data/"beta.effects")==0,
                  {"http_status":status})
            status,headers,body=mcp("initialize","/mcp",token=key_token,number=124)
            check("global_route_initialize_accepted",status==200)
            global_sid=next((v for k,v in headers.items() if k.lower()=="mcp-session-id"),None)
            status,headers,body=mcp("tools/list","/mcp",token=key_token,
                                   session=global_sid,number=125)
            global_listing=parsed_json(body)
            global_names=[x.get("name","") for x in global_listing.get("result",{}).get("tools",[])
                          if isinstance(x,dict)]
            check("global_catalog_excludes_beta",
                  status==200 and global_names and
                  not any(n.startswith("beta") for n in global_names),
                  {"http_status":status,"catalog":global_names[:10]})
            check("beta_never_executed",effects(data/"beta.effects")==0)
            summary["beta_effects"]=effects(data/"beta.effects")
            status,headers,body=request("PUT","/api/auth/keys/"+str(key_id),
                                       {"enabled":False},management)
            check("real_personal_key_disable",status==200,
                  {"http_status":status})
            status,headers,body=mcp("tools/call","/mcp/alpha",selected,
                    key_token,sid,{"nonce":"alpha:synthetic"},number=126)
            summary["disabled_key_refused"]=int(rejected(status,body))
            check("disabled_key_rejected_at_invocation",
                  rejected(status,body) and effects(data/"alpha.effects")==1,
                  {"http_status":status})
            receipt["pass"]=True
    except Exception as e:
        receipt["failure_class"]=type(e).__name__
        if isinstance(e,AssertionError) and e.args and isinstance(e.args[0],str):
            receipt["failed_check"]=e.args[0][:130]
        else:
            receipt["failed_check"]="native_provider_probe_exception"
    finally:
        if started:
            subprocess.run(["docker","rm","-f",CONTAINER],
                           capture_output=True,timeout=15,check=False)
        active=check_cli("docker","ps","-aq","--filter","name=^/"+CONTAINER+"$")
        cleanup_error=active.returncode!=0 or bool(active.stdout.strip())
        receipt["cleanup_pass"]=not cleanup_error
        receipt["check_count"]=len(checks)
        receipt["passed_checks"]=sum(1 for x in checks if x["pass"])
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("MCPHUB_NATIVE_RECEIPT",json.dumps({
            "pass":receipt["pass"],"arch":args.arch,
            "checks":len(checks),"passed":receipt["passed_checks"],
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check"),
            "cleanup_pass":not cleanup_error},sort_keys=True),flush=True)
    (out/"outcomes.csv").write_text(
        "assertion,pass\n"+
        "".join(x["name"]+","+str(x["pass"]).lower()+"\n" for x in checks))
    (out/"summary.svg").write_text(render_svg(summary))
    rows="".join("<tr><td>"+html.escape(x["name"])+"</td><td>"+
                 ("PASS" if x["pass"] else "FAIL")+"</td></tr>" for x in checks)
    page=(
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Native MCPHub exact release qualification</title>'
      '<style>body{margin:0;background:#edf3f7;color:#193e56;font:16px Arial,sans-serif}'
      'main{max-width:1180px;margin:auto;padding:43px 28px}.lead{color:#536f81;line-height:1.55}'
      'h1{font-size:35px;margin:6px 0 12px}.cards{display:flex;flex-wrap:wrap;gap:12px}'
      '.card{background:white;border:1px solid #cbdce6;padding:22px;border-radius:12px}'
      '.card b{font-size:30px;display:block}.card span{font-size:12px;color:#527183}'
      'article{background:white;border:1px solid #cbdce6;border-radius:12px;padding:24px;margin-top:24px}'
      'table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px;'
      'border-bottom:1px solid #e0e9ef;font-size:13px}img{max-width:680px;width:100%}'
      '.note{border-left:3px solid #a68b57;background:#fff9e9;padding:16px;line-height:1.5}'
      '</style><main><p>PUBLIC SYNTHETIC · ACTUAL SHIPPED PROVIDER IMAGE</p>'
      '<h1>MCPHub v1.3.13 — native key-scope check</h1>'
      '<p class="lead">Digest-pinned upstream multi-architecture image, two generated '
      'stdio MCP servers, admin-owned personal key restricted to alpha, and '
      'request-time refusal of beta/disabled key. No user/tenant data.</p>'
      '<div class="cards"><div class="card"><b>'+("PASS" if receipt["pass"] else "RED")+
      '</b><span>Exact-release native result</span></div>'
      '<div class="card"><b>'+str(receipt["passed_checks"])+
      "/"+str(len(checks))+'</b><span>Assertions</span></div>'
      '<div class="card"><b>'+html.escape(args.arch.upper())+
      '</b><span>Native runner</span></div></div>'
      '<article><img src="summary.svg" alt="MCPHub native effect summary"></article>'
      '<article><h2>Independent assertion ledger</h2><table><thead>'
      '<tr><th>Native behavior</th><th>Result</th></tr></thead><tbody>'
      +rows+'</tbody></table></article>'
      '<p class="note"><strong>Acceptance boundary:</strong> This is a sampled shipping '
      'provider-native smoke test only. No authentic delegated-human/workset identity, '
      'complete 12/60/3 Tool Belt lifecycle, managed ChatGPT tenant, 24-hour soak or '
      'automatic production selection is established.</p>'
      '<p><a href="receipt.json">JSON source/effect receipt</a> · '
      '<a href="outcomes.csv">Assertion CSV</a></p></main></html>'
    )
    (out/"index.html").write_text(page)
    return 0 if receipt["pass"] and not cleanup_error else 1

if __name__=="__main__":
    sys.exit(main())
