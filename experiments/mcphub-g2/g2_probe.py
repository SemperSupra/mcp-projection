#!/usr/bin/env python3
"""Actual shipping MCPHub G2 tool-toggle and route parity synthetic workcell.

Reuses the original public C18 HTTP/MCP primitive unchanged, testing native
MCPHub user-owned key scopes, 3 independent saved key configurations and
request-time editing/revocation. Keys are not native durable Tool Belt objects.
"""
import argparse
import concurrent.futures
import csv
import hashlib
import html
import importlib.util
import json
import pathlib
import secrets
import shutil
import subprocess
import sys
import tempfile
import time

SERVICES = ["svc%02d"%i for i in range(1,13)]
OPS = ["read","search","lookup","summarize","inspect"]
BELTS = {
    "research":SERVICES[0:4],
    "engineering":SERVICES[4:8],
    "operations":SERVICES[8:12],
}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--donor",required=True,type=pathlib.Path)
    parser.add_argument("--fixture",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    parser.add_argument("--arch",required=True)
    a=parser.parse_args()
    donor=a.donor.resolve()
    spec=importlib.util.spec_from_file_location(
        "mcphub_c18",donor/"experiments/mcphub-native-smoke/probe.py")
    m=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    out=a.out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    checks=[]
    phases=[]
    catalog=[]
    recorded=[]
    state={
        "schema":"mcphub-native-g2-tool-policy/v1",
        "source_tag":"v1.3.13",
        "source_commit":"30e46e4cb723f5fd5ec0724b711cddb50ec733fd",
        "donor_source":"SemperSupra/mcp-projection@c418a6a55962708f4a1b82331a073626ccdfa7a0",
        "image":m.IMAGE,
        "arch":a.arch,
        "pass":False,
        "checks":checks,"phases":phases,
        "limits":["12 generated stdio servers/60 native tools; no personal/owner data",
                  "three saved bearer-key scopes are NOT native saved Tool Belt objects",
                  "scope mutation through key admin API is NOT per-principal native belt selection",
                  "no authentic delegated user/workset grant, tenant entitlement or audit sink",
                  "not an operational 24-hour service or G6 production acceptance"]
    }
    def check(name,predicate,details=None):
        value=bool(predicate)
        checks.append({"name":name,"pass":value})
        if details is not None:
            recorded.append({"assertion":name,"details":details})
        if not value:raise AssertionError(name)
    def scopes(group):
        return list(BELTS[group])
    def mcp_list(token,session,ident):
        status,headers,raw=m.mcp("tools/list","/mcp",token=token,
                                 session=session,number=ident)
        obj=m.parsed_json(raw)
        tools=obj.get("result",{}).get("tools",[])
        return status,tools
    def mcp_connect(token,number):
        status,headers,raw=m.mcp("initialize","/mcp",token=token,number=number)
        obj=m.parsed_json(raw)
        check("mcp_initialize_"+str(number),
              status==200 and not obj.get("error"))
        sid=next((v for k,v in headers.items() if k.lower()=="mcp-session-id"),None)
        return sid
    def count_logs(data):
        return {s:m.effects(data/(s+".effects")) for s in SERVICES}
    def tool_name(service,tools):
        matches=[x["name"] for x in tools if x["name"].startswith(service+"-") and
                 x["name"].endswith("-read")]
        if len(matches)!=1:raise AssertionError("MISSING_QUALIFIED_TOOL_"+service)
        return matches[0]
    def perform_call(label,service,token,sid,name,number):
        before=count_logs(data)
        status,headers,raw=m.mcp("tools/call","/mcp",name,token,sid,
                 {"nonce":service+":read"},number=number)
        reply=m.parsed_json(raw)
        allowed=(status==200 and not reply.get("error") and
                 reply.get("result",{}).get("isError") is not True)
        after=count_logs(data)
        return {"label":label,"http":status,"allowed":allowed,
                "service":service,"tool":name,
                "target_effect_delta":after[service]-before[service]}
    started=False
    data=None
    try:
        with tempfile.TemporaryDirectory(prefix="mcphub-scale-") as directory:
            data=pathlib.Path(directory)/"data"
            data.mkdir(mode=0o700)
            source=a.fixture.resolve()
            shutil.copyfile(source,data/"synthetic.mjs")
            settings={"mcpServers":{
                s:{"type":"stdio","command":"node",
                   "args":["/app/data/synthetic.mjs",s],
                   "enabled":True,"visibility":"public","owner":"admin"}
                for s in SERVICES}}
            (data/"mcp_settings.json").write_bytes(m.canonical(settings))
            state["fixture_settings_sha256"]=m.sha((data/"mcp_settings.json").read_bytes())
            state["fixture_source_sha256"]=m.sha((data/"synthetic.mjs").read_bytes())
            image=m.check_cli("docker","image","inspect","--format",
                              "{{.Architecture}}",m.IMAGE)
            check("official_image_present",image.returncode==0)
            arch="arm64" if a.arch=="arm64" else "amd64"
            check("native_arch_image",image.stdout.strip()==arch)
            password=secrets.token_urlsafe(27)
            jwt=secrets.token_urlsafe(42)
            crypt=secrets.token_urlsafe(42)
            cmd=["docker","run","-d","--rm","--init",
                 "--name",m.CONTAINER,"-p","127.0.0.1:38050:3000",
                 "-v",str(data)+":/app/data",
                 "-e","ADMIN_PASSWORD="+password,
                 "-e","JWT_SECRET="+jwt,
                 "-e","MCPHUB_CREDENTIAL_ENCRYPTION_KEY="+crypt,
                 "-e","DISABLE_WEB=true",m.IMAGE]
            start=m.check_cli(*cmd,timeout=60)
            check("native_real_mcphub_container_started",start.returncode==0)
            started=True
            healthy=False
            for _ in range(85):
                try:
                    code,h,b=m.request("GET","/health",timeout=3)
                    if code==200:
                        healthy=True
                        break
                except (OSError,TimeoutError):
                    pass
                time.sleep(1)
            check("native_provider_health_ready",healthy)
            code,h,b=m.request("POST","/api/auth/login",
                             {"username":"admin","password":password})
            obj=m.parsed_json(b)
            admin=obj.get("token")
            check("real_admin_login",code==200 and obj.get("success") is True
                  and isinstance(admin,str) and len(admin)>30)
            auth={"x-auth-token":admin}
            code,h,b=m.request("GET","/api/auth/keys/server-options?owner=admin",
                               headers=auth)
            options=m.parsed_json(b).get("data") or []
            found={x.get("name") for x in options if isinstance(x,dict)}
            check("twelve_distinct_servers_administrable",
                  code==200 and set(SERVICES)<=found,
                  {"count":len(found)})
            def create_key(name,scope,scope_type="servers"):
                payload={"name":"public-"+name+"-agent",
                         "enabled":True,"kind":"user","owner":"admin",
                         "accessType":scope_type}
                if scope_type=="servers":payload["allowedServers"]=scope
                code,h,b=m.request("POST","/api/auth/keys",payload,auth)
                obj=m.parsed_json(b)
                info=obj.get("data") or {}
                key=info.get("token")
                check("native_personal_key_created_"+name,
                      code==201 and obj.get("success") is True and
                      info.get("kind")=="user" and info.get("owner")=="admin" and
                      isinstance(key,str) and key.startswith("mcphub_") and
                      isinstance(info.get("id"),str))
                return info["id"],key
            full_id,full_token=create_key("owner-all",[],"all")
            keys={}
            for group,services in BELTS.items():
                key_id,token=create_key(group,services)
                keys[group]={"id":key_id,"token":token,"session":None,"tools":[]}
            # Verify full actual 60 tool catalog, not just static JSON counts.
            full_sid=mcp_connect(full_token,101)
            ready=False
            fulltools=[]
            for _ in range(30):
                code,fulltools=mcp_list(full_token,full_sid,102)
                if code==200 and len(fulltools)==60:
                    ready=True
                    break
                time.sleep(2)
            check("full_shipping_catalog_12_by_5",ready,
                  {"actual_tool_count":len(fulltools),"http":code})
            names=[x.get("name") for x in fulltools]
            check("sixty_distinct_fully_qualified_tool_ids",
                  len(names)==len(set(names))==60)
            schemas=[m.sha(m.canonical(x.get("inputSchema"))) for x in fulltools]
            check("sixty_distinct_native_tool_schema_hashes",
                  len(schemas)==len(set(schemas))==60)
            for x in fulltools:
                catalog.append({"name":x["name"],"schema_sha256":
                                m.sha(m.canonical(x.get("inputSchema")))})
            for group,spec in keys.items():
                spec["session"]=mcp_connect(spec["token"],
                                             201+len([q for q in keys if q<group]))
                code,listed=mcp_list(spec["token"],spec["session"],300+len(group))
                check("twenty_actual_tools_for_"+group,
                      code==200 and len(listed)==20)
                allowed_prefix=tuple(x+"-" for x in BELTS[group])
                names=[x.get("name","") for x in listed]
                check("scope_exact_service_partition_"+group,
                      all(n.startswith(allowed_prefix) for n in names)
                      and len(names)==len(set(names))==20)
                spec["tools"]=listed
            # 3 concurrent independently authenticated scoped-client calls.
            work=[("alpha-research","svc01","research",405),
                  ("beta-engineering","svc05","engineering",406),
                  ("gamma-operations","svc09","operations",407)]
            def task(item):
                label,svc,group,number=item
                spec=keys[group]
                name=tool_name(svc,spec["tools"])
                return perform_call(label,svc,spec["token"],
                                    spec["session"],name,number)
            with concurrent.futures.ThreadPoolExecutor(max_workers=3) as pool:
                results=list(pool.map(task,work))
            check("three_concurrent_actual_scoped_calls",
                  len(results)==3 and all(x["allowed"] and
                    x["target_effect_delta"]==1 for x in results))
            phases.append({"phase":"three_scoped_clients","calls":results,
                           "effects":count_logs(data)})

            # C20 G2 independent provider-native per-tool revocation and route-parity
            # checks. All calls use previously created authenticated real keys and
            # an already-running shipping-version MCPHub container, never a mock.
            c20=keys["research"]
            c20_token=c20["token"]
            c20_sid=c20["session"]
            g2_start_effects=count_logs(data)
            code,h,raw=m.mcp("initialize","/mcp/svc01",token=c20_token,number=501)
            check("g2_allowed_direct_initialize",
                  code==200 and not m.parsed_json(raw).get("error"),
                  {"http":code})
            direct_sid=next((v for k,v in h.items()
                             if k.lower()=="mcp-session-id"),None)
            code,h,raw=m.mcp("tools/list","/mcp/svc01",token=c20_token,
                             session=direct_sid,number=502)
            direct_names=[x.get("name","") for x in
                          m.parsed_json(raw).get("result",{}).get("tools",[])]
            direct_read=next((n for n in direct_names if n.endswith("read")),None)
            check("g2_allowed_direct_catalog",
                  code==200 and len(direct_names)==5 and direct_read is not None,
                  {"http":code,"count":len(direct_names)})
            before=count_logs(data)
            wrong_init,wrong_headers,wrong_raw=m.mcp("initialize","/mcp/svc05",
                                                    token=c20_token,number=503)
            wrong_sid=next((v for k,v in wrong_headers.items()
                            if k.lower()=="mcp-session-id"),None)
            wrong_status,wh,wrong_body=m.mcp(
                "tools/call","/mcp/svc05","svc05-read",c20_token,wrong_sid,
                {"nonce":"svc05:read"},number=504)
            check("g2_disallowed_direct_route_invocation_refused",
                  m.rejected(wrong_status,wrong_body) and count_logs(data)==before,
                  {"initialize_http":wrong_init,"call_http":wrong_status})
            wrong_status,wh,wrong_body=m.mcp(
                "tools/call","/mcp","svc05-read",c20_token,c20_sid,
                {"nonce":"svc05:read"},number=505)
            check("g2_disallowed_global_route_invocation_refused",
                  m.rejected(wrong_status,wrong_body) and count_logs(data)==before,
                  {"call_http":wrong_status})
            toggle_path="/api/servers/svc01/tools/toggle"
            toggle_data={"enabled":False,"tools":["read"]}
            code,h,raw=m.request("POST",toggle_path,toggle_data,auth)
            check("g2_real_admin_disable_tool_api",
                  code==200 and m.parsed_json(raw).get("success") is True,
                  {"http":code})
            # Discovery is a separate assertion from invocation-time denial.
            code,disabled_catalog=mcp_list(c20_token,c20_sid,506)
            check("g2_disabled_tool_hidden_global_discovery",
                  code==200 and "svc01-read" not in
                  {x.get("name") for x in disabled_catalog})
            code,h,raw=m.mcp("tools/list","/mcp/svc01",token=c20_token,
                             session=direct_sid,number=507)
            direct_disabled=[x.get("name","") for x in
                             m.parsed_json(raw).get("result",{}).get("tools",[])]
            check("g2_disabled_tool_hidden_direct_discovery",
                  code==200 and direct_read not in direct_disabled)
            before=count_logs(data)
            code,h,raw=m.mcp("tools/call","/mcp","svc01-read",c20_token,c20_sid,
                             {"nonce":"svc01:read"},number=508)
            check("g2_disabled_tool_refused_cached_global_session",
                  m.rejected(code,raw) and count_logs(data)==before,
                  {"http":code})
            code,h,raw=m.mcp("tools/call","/mcp/svc01",direct_read,
                             c20_token,direct_sid,{"nonce":"svc01:read"},number=509)
            check("g2_disabled_tool_refused_cached_direct_session",
                  m.rejected(code,raw) and count_logs(data)==before,
                  {"http":code})
            # Smart routing may be unconfigured without embeddings. A zero-effect
            # negative-control alone does NOT qualify smart policy enforcement.
            smart_status,sh,sr=m.mcp("tools/call","/mcp/$smart","svc01-read",
                                    c20_token,None,{"nonce":"svc01:read"},
                                    number=510)
            smart_refused=m.rejected(smart_status,sr)
            check("g2_smart_route_disabled_zero_effect_negative_control",
                  count_logs(data)==before,
                  {"http":smart_status,"refused":smart_refused,
                   "qualification":"NOT_QUALIFIED_without_configured_smart_route"})
            code,h,raw=m.request("POST",toggle_path,
                                 {"enabled":True,"tools":["read"]},auth)
            check("g2_real_admin_reenable_tool_api",
                  code==200 and m.parsed_json(raw).get("success") is True,
                  {"http":code})
            code,restored_catalog=mcp_list(c20_token,c20_sid,511)
            check("g2_restored_global_discovery",
                  code==200 and "svc01-read" in
                  {x.get("name") for x in restored_catalog})
            code,h,raw=m.mcp("tools/list","/mcp/svc01",token=c20_token,
                             session=direct_sid,number=512)
            direct_restored=[x.get("name","") for x in
                             m.parsed_json(raw).get("result",{}).get("tools",[])]
            check("g2_restored_direct_discovery",
                  code==200 and direct_read in direct_restored)
            check("g2_no_extra_upstream_effects_under_policy_mutation",
                  count_logs(data)==g2_start_effects)
            phases.append({"phase":"g2_tool_level_policy_mutation",
                           "effects":count_logs(data),
                           "smart_route_result":"NOT_QUALIFIED_without_configured_smart_route"})
            alpha=keys["research"]
            old_name=tool_name("svc01",alpha["tools"])
            forbidden="svc05-read"
            before=count_logs(data)
            status,h,raw=m.mcp("tools/call","/mcp",forbidden,alpha["token"],
                    alpha["session"],{"nonce":"svc05:read"},number=415)
            check("alpha_cross_key_scope_denied_at_invocation",
                  m.rejected(status,raw) and count_logs(data)==before,
                  {"http":status})
            # Edit *existing* key, no new token or simulated gateway policy.
            code,h,b=m.request("PUT","/api/auth/keys/"+alpha["id"],
                    {"accessType":"servers","allowedServers":BELTS["operations"]},auth)
            check("native_mutate_same_key_scope",code==200)
            # Old tool must now be denied at tools/call, even using old session.
            before=count_logs(data)
            status,h,raw=m.mcp("tools/call","/mcp",old_name,alpha["token"],
                 alpha["session"],{"nonce":"svc01:read"},number=416)
            check("old_alpha_tool_now_denied_without_reissue",
                  m.rejected(status,raw) and count_logs(data)==before,
                  {"http":status})
            # Re-discover same credential after scope update; exact ops catalog.
            code,updated=mcp_list(alpha["token"],alpha["session"],417)
            newnames=[x.get("name","") for x in updated]
            check("scope_switch_new_twenty_tool_catalog",
                  code==200 and len(newnames)==20 and
                  all(n.startswith(tuple(s+"-" for s in BELTS["operations"]))
                      for n in newnames),{"count":len(newnames)})
            new_name=tool_name("svc09",updated)
            change=perform_call("alpha-after-switch","svc09",alpha["token"],
                                 alpha["session"],new_name,418)
            check("new_scope_invoke_same_credential",
                  change["allowed"] and change["target_effect_delta"]==1)
            beta=keys["engineering"]
            beta_call=perform_call("beta-unaffected","svc05",beta["token"],
                                    beta["session"],tool_name("svc05",beta["tools"]),419)
            check("other_principal_scope_unchanged",
                  beta_call["allowed"] and beta_call["target_effect_delta"]==1)
            phases.append({"phase":"key_scope_updated","calls":[change,beta_call],
                           "effects":count_logs(data)})
            code,h,b=m.request("PUT","/api/auth/keys/"+alpha["id"],
                               {"enabled":False},auth)
            check("native_key_disabled",code==200)
            before=count_logs(data)
            status,h,raw=m.mcp("tools/call","/mcp",new_name,alpha["token"],
                    alpha["session"],{"nonce":"svc09:read"},number=420)
            check("disabled_key_denied_in_prior_session",
                  m.rejected(status,raw) and count_logs(data)==before,
                  {"http":status})
            counts=count_logs(data)
            check("exact_five_native_upstream_effects",
                  sum(counts.values())==5 and counts["svc01"]==1 and
                  counts["svc05"]==2 and counts["svc09"]==2)
            check("zero_forbidden_upstream_effects",
                  all(v==0 for k,v in counts.items() if k not in
                      ("svc01","svc05","svc09")))
            state["effects"]=counts
            state["catalog_count"]=len(catalog)
            state["schema_count"]=len(set(schemas))
            state["three_scopes"]={k:list(v) for k,v in BELTS.items()}
            state["pass"]=True
    except Exception as e:
        state["failure_class"]=type(e).__name__
        if isinstance(e,AssertionError) and e.args and isinstance(e.args[0],str):
            state["failed_check"]=e.args[0][:130]
        else:
            state["failed_check"]="native_provider_probe_exception"
    finally:
        if started:
            subprocess.run(["docker","rm","-f",m.CONTAINER],
                           capture_output=True,timeout=15,check=False)
        active=m.check_cli("docker","ps","-aq","--filter","name=^/"+m.CONTAINER+"$")
        state["cleanup_pass"]=active.returncode==0 and not active.stdout.strip()
        state["check_count"]=len(checks)
        state["pass_count"]=sum(x["pass"] for x in checks)
        (out/"receipt.json").write_text(json.dumps(state,indent=2,sort_keys=True)+"\n")
        print("MCPHUB_NATIVE_G2_TOGGLE",json.dumps({
            "pass":state["pass"],"arch":a.arch,
            "checks":len(checks),"passed":state["pass_count"],
            "catalog_count":state.get("catalog_count"),
            "schema_count":state.get("schema_count"),
            "actual_effects":sum(state.get("effects",{}).values()),
            "failure_class":state.get("failure_class"),
            "failed_check":state.get("failed_check"),
            "cleanup_pass":state["cleanup_pass"]},sort_keys=True),flush=True)
    with (out/"checks.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("name","pass"))
        writer.writeheader()
        writer.writerows(checks)
    with (out/"catalog.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("name","schema_sha256"))
        writer.writeheader()
        writer.writerows(catalog)
    (out/"phases.json").write_text(json.dumps(phases,sort_keys=True,indent=2)+"\n")
    (out/"observations.json").write_text(json.dumps(recorded,sort_keys=True,indent=2)+"\n")
    counts=state.get("effects",{})
    bars=[]
    for i,svc in enumerate(SERVICES):
        y=103+i*43
        n=counts.get(svc,0)
        width=round(300*n/2)
        bars.append(f'<text x="25" y="{y+17}" fill="#173f58" font-size="15">{svc}</text>'
                    f'<rect x="142" y="{y}" rx="6" width="300" height="23" fill="#dbeaf2"/>'
                    f'<rect x="142" y="{y}" rx="6" width="{width}" height="23" fill="#267f94"/>'
                    f'<text x="468" y="{y+17}" fill="#173f58" font-size="15">{n}</text>')
    (out/"effects.svg").write_text(
       '<svg xmlns="http://www.w3.org/2000/svg" width="660" height="690" viewBox="0 0 660 690" '
       'role="img" aria-label="MCPHub twelve synthetic upstream effect ledger">'
       '<rect width="660" height="690" rx="14" fill="#f3f7fa"/>'
       '<text x="25" y="46" font-family="Arial,sans-serif" fill="#173f58" '
       'font-size="23" font-weight="bold">Native MCPHub · 12 upstreams</text>'
       '<g font-family="Arial,sans-serif">'+"".join(bars)+'</g>'
       '<text x="25" y="661" fill="#526f80" font-size="14" font-family="Arial,sans-serif">'
       'Scoped agent keys are not native saved Tool Belt objects</text></svg>')
    rows="".join('<tr><td>'+html.escape(x["name"])+
                 '</td><td>'+("PASS" if x["pass"] else "RED")+
                 '</td></tr>' for x in checks)
    page=(
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Native MCPHub 12-service 60-tool G1 screen</title>'
      '<style>body{margin:0;background:#edf3f7;color:#173f58;font:16px Arial,sans-serif}'
      'main{max-width:1180px;margin:auto;padding:43px 28px}.lead{color:#557385;line-height:1.55}'
      'h1{font-size:35px;margin:6px 0 12px}.cards{display:flex;flex-wrap:wrap;gap:12px}'
      '.card{background:white;border:1px solid #cbdce6;padding:22px;border-radius:12px}'
      '.card b{font-size:30px;display:block}.card span{font-size:12px;color:#527183}'
      'article{background:white;border:1px solid #cbdce6;border-radius:12px;padding:24px;margin-top:24px}'
      'table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:9px;'
      'border-bottom:1px solid #e0e9ef;font-size:13px}img{max-width:660px;width:100%}'
      '.note{border-left:3px solid #a68b57;background:#fff9e9;padding:16px;line-height:1.5}'
      '</style><main><p>PUBLIC SYNTHETIC · NATIVE MCPHUB V1.3.13</p>'
      '<h1>12 upstreams · 60 tools · three key scopes</h1>'
      '<p class="lead">Digest-pinned provider-native MCPHub, 12 actual generated stdio MCP servers, '
      'five schema-distinct tools per server, three independent 20-tool personal agent-key scopes, '
      'plus mutable scope and invoke-time key revocation.</p>'
      '<div class="cards"><div class="card"><b>'+("PASS" if state["pass"] else "RED")+
      '</b><span>Native screen</span></div>'
      '<div class="card"><b>'+str(state.get("catalog_count",0))+
      '</b><span>Native catalog tools</span></div>'
      '<div class="card"><b>'+str(state.get("schema_count",0))+
      '</b><span>Distinct schemas</span></div>'
      '<div class="card"><b>'+str(sum(counts.values()))+
      '</b><span>Actual upstream effects</span></div></div>'
      '<article><img src="effects.svg" alt="Observed native upstream effects"></article>'
      '<article><h2>Independent assertion ledger</h2><table><thead>'
      '<tr><th>Native behavior</th><th>Result</th></tr></thead><tbody>'
      +rows+'</tbody></table></article>'
      '<p class="note"><strong>Acceptance boundary:</strong> Three scopes are independent '
      'user-owned keys attached to the admin principal; they do not prove native saved '
      'Tool Belt lifecycle or delegated workset admission. This is a synthetic G1 scale '
      'screen, not production G1/G2 acceptance, entitlement or service deployment.</p>'
      '<p><a href="receipt.json">JSON execution receipt</a> · '
      '<a href="catalog.csv">60 tool identity/schema hashes</a> · '
      '<a href="checks.csv">Assertions CSV</a></p></main></html>'
    )
    (out/"index.html").write_text(page)
    return 0 if state["pass"] and state["cleanup_pass"] else 1

if __name__=="__main__":
    sys.exit(main())
