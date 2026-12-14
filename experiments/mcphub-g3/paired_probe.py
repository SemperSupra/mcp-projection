#!/usr/bin/env python3
"""Actual current-release MCPHub 12-service/60-tool public synthetic G1 workcell.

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
        "schema":"mcphub-native-g3-paired-discovery/v1",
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

            # C21 G3: a narrow native paired discovery-path latency screen.
            # Same public fixture/version, different transport (stdio direct vs HTTP
            # via MCPHub): this is NOT a protocol-matched production throughput test.
            import statistics
            import random
            import math
            import csv as benchmark_csv
            direct=subprocess.Popen(["node",str(source),"svc01"],
                                    stdin=subprocess.PIPE,stdout=subprocess.PIPE,
                                    stderr=subprocess.DEVNULL,text=True,bufsize=1)
            try:
                def direct_request(method,number):
                    request=json.dumps({"jsonrpc":"2.0","id":number,
                                        "method":method},separators=(",",":"))+"\n"
                    start_ns=time.perf_counter_ns()
                    direct.stdin.write(request)
                    direct.stdin.flush()
                    line=direct.stdout.readline()
                    elapsed_ms=(time.perf_counter_ns()-start_ns)/1e6
                    if not line:
                        raise AssertionError("g3_direct_stdio_unexpected_eof")
                    response=json.loads(line)
                    if "error" in response:
                        raise AssertionError("g3_direct_stdio_rpc_error")
                    return elapsed_ms,response,len(line.encode("utf-8"))
                _,direct_hello,_=direct_request("initialize",601)
                check("g3_real_direct_fixture_initialized",
                      direct_hello.get("result",{}).get("serverInfo",{}).get("name")==
                      "synthetic-svc01")
                token=keys["research"]["token"]
                code,hh,raw=m.mcp("initialize","/mcp/svc01",token=token,number=602)
                check("g3_native_gateway_direct_route_initialized",
                      code==200 and not m.parsed_json(raw).get("error"),
                      {"http":code})
                gateway_sid=next((v for k,v in hh.items()
                                  if k.lower()=="mcp-session-id"),None)
                baseline_effects=count_logs(data)
                sample_rows=[]
                for iteration in range(110):
                    def direct_sample():
                        ms,resp,size=direct_request("tools/list",700+iteration)
                        count=len(resp.get("result",{}).get("tools",[]))
                        return ms,size,count
                    def gateway_sample():
                        start_ns=time.perf_counter_ns()
                        status,headers,body=m.mcp("tools/list","/mcp/svc01",
                            token=token,session=gateway_sid,number=900+iteration)
                        elapsed_ms=(time.perf_counter_ns()-start_ns)/1e6
                        count=len(m.parsed_json(body).get("result",{}).get("tools",[]))
                        if status!=200:
                            raise AssertionError("g3_gateway_native_http_failure")
                        return elapsed_ms,len(body),count
                    if iteration%2:
                        gateway_result=gateway_sample()
                        direct_result=direct_sample()
                    else:
                        direct_result=direct_sample()
                        gateway_result=gateway_sample()
                    if direct_result[2]!=5 or gateway_result[2]!=5:
                        raise AssertionError("g3_tool_count_parity")
                    if iteration>=10:
                        sample_rows.append({
                            "pair":iteration-10,
                            "order":"gateway-first" if iteration%2 else "direct-first",
                            "stdio_ms":round(direct_result[0],6),
                            "gateway_ms":round(gateway_result[0],6),
                            "stdio_bytes":direct_result[1],
                            "gateway_bytes":gateway_result[1]})
                check("g3_native_100_alternating_paired_samples",
                      len(sample_rows)==100 and
                      len({r["pair"] for r in sample_rows})==100)
                check("g3_discovery_is_read_only",
                      count_logs(data)==baseline_effects)
                def pct(values,p):
                    sorted_values=sorted(values)
                    index=min(len(sorted_values)-1,
                              max(0,math.ceil((p/100)*len(sorted_values))-1))
                    return round(sorted_values[index],6)
                dvals=[r["stdio_ms"] for r in sample_rows]
                gvals=[r["gateway_ms"] for r in sample_rows]
                median_ratio=statistics.median(gvals)/statistics.median(dvals)
                rng=random.Random(21021)
                ratios=[]
                for _ in range(500):
                    picks=[rng.randrange(100) for _ in range(100)]
                    d=statistics.median(dvals[i] for i in picks)
                    g=statistics.median(gvals[i] for i in picks)
                    ratios.append(g/d)
                ratios.sort()
                perf={
                    "schema":"mcphub-native-g3-paired-discovery-screen/v1",
                    "source_fixture_sha256":state["fixture_source_sha256"],
                    "upstream_release":state["source_commit"],
                    "image":m.IMAGE,"arch":a.arch,
                    "warmup_pairs":10,"measured_pairs":100,"bootstrap_samples":500,
                    "alternation":"AB/BA deterministic",
                    "direct":{"route":"persistent node stdio svc01 tools/list",
                              "p50_ms":pct(dvals,50),"p95_ms":pct(dvals,95),
                              "response_bytes_median":statistics.median(
                                  r["stdio_bytes"] for r in sample_rows)},
                    "gateway":{"route":"authenticated MCPHub /mcp/svc01 tools/list",
                               "p50_ms":pct(gvals,50),"p95_ms":pct(gvals,95),
                               "response_bytes_median":statistics.median(
                                   r["gateway_bytes"] for r in sample_rows)},
                    "median_ratio_gateway_over_direct":round(median_ratio,6),
                    "bootstrap_ratio_95pct":[round(ratios[12],6),
                                              round(ratios[487],6)],
                    "limitations":[
                        "stdio and HTTP transport semantics differ: NOT a protocol-matched baseline",
                        "tools/list discovery only; NOT tools/call throughput or latency",
                        "single long-lived client, no load/concurrency confidence",
                        "host Node and container Node runtime may differ",
                        "local loopback synthetic fixture, not network/tenant performance",
                        "no CPU/RSS/24h data, G3 complete acceptance remains OPEN"
                    ],
                    "samples":sample_rows
                }
                check("g3_monotonic_positive_latency_and_ratio",
                      min(dvals)>0 and min(gvals)>0 and median_ratio>0 and
                      0<ratios[12]<=ratios[487] and
                      all(math.isfinite(x) for x in dvals+gvals+ratios))
                (out/"performance.json").write_text(
                    json.dumps(perf,indent=2,sort_keys=True)+"\n")
                with (out/"performance.csv").open("w",newline="") as stream:
                    writer=benchmark_csv.DictWriter(stream,
                        fieldnames=["pair","order","stdio_ms","gateway_ms",
                                    "stdio_bytes","gateway_bytes"])
                    writer.writeheader()
                    writer.writerows(sample_rows)
                # Source-custody-friendly report: no bearer tokens or private URLs.
                highest=max(perf["direct"]["p95_ms"],
                            perf["gateway"]["p95_ms"],0.000001)
                bars=""
                for i,(label,values) in enumerate((
                        ("Direct stdio",perf["direct"]),
                        ("Native MCPHub",perf["gateway"]))):
                    y=105+i*95
                    width=int(500*values["p50_ms"]/highest)
                    bars+=('<text x="20" y="'+str(y)+'" font-size="18">'
                           +html.escape(label)+'</text>'
                           '<rect x="20" y="'+str(y+12)+
                           '" width="'+str(width)+'" height="28" fill="#287c95"/>'
                           '<text x="20" y="'+str(y+60)+'" font-size="15">'
                           +str(values["p50_ms"])+' ms p50 / '+
                           str(values["p95_ms"])+' ms p95</text>')
                svg=('<svg xmlns="http://www.w3.org/2000/svg" width="720" height="360" '
                     'viewBox="0 0 720 360"><rect width="720" height="360" '
                     'fill="#f3f7fa"/><text x="20" y="46" font-size="23" '
                     'fill="#193e56">Native G3 · paired discovery screen</text>'+
                     bars+'<text x="20" y="335" font-size="14">'
                     'stdio vs HTTP are not protocol matched</text></svg>')
                (out/"performance.svg").write_text(svg)
                html_report=('<html><meta charset="utf-8"><title>Tool Belt G3 paired '
                    'discovery</title><style>body{font-family:Arial,sans-serif;'
                    'background:#edf3f7;color:#193e56;padding:48px}'
                    'main{max-width:950px;margin:auto}section{background:white;'
                    'border-radius:16px;padding:24px;margin-top:24px}'
                    'h1{font-size:35px}p{line-height:1.55}</style><main>'
                    '<h1>Tool Belt G3 · Direct vs MCPHub</h1>'
                    '<p>Actual synthetic upstream, released MCPHub native runtime, '
                    '100 alternating paired measurements on '+html.escape(a.arch)+
                    '. Discovery-only transport screen; NOT full G3 acceptance.</p>'
                    '<section><h2>Measured median ratio</h2><p style="font-size:42px">'
                    +str(perf["median_ratio_gateway_over_direct"])+
                    '×</p><p>95% paired bootstrap: '+
                    str(perf["bootstrap_ratio_95pct"])+
                    '</p></section><section><img src="performance.svg" '
                    'width="720" alt="Paired native discovery times"></section>'
                    '<section><h2>Limitations</h2><p>'+
                    '<p>'.join(html.escape(x) for x in perf["limitations"])+
                    '</p></section></main></html>')
                (out/"performance.html").write_text(html_report)
                state["g3_perf"]={"sample_pairs":100,
                    "direct_p50_ms":perf["direct"]["p50_ms"],
                    "gateway_p50_ms":perf["gateway"]["p50_ms"],
                    "ratio":perf["median_ratio_gateway_over_direct"],
                    "full_g3_qualified":False}
            finally:
                direct.terminate()
                try: direct.wait(timeout=3)
                except subprocess.TimeoutExpired:
                    direct.kill()
                    direct.wait(timeout=3)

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
        print("MCPHUB_NATIVE_G3_PAIRED",json.dumps({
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
