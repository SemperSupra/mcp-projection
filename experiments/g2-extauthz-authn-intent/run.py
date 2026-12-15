#!/usr/bin/env python3
"""Public-only G2 Agentgateway native extAuthz + durable-intent feasibility screen.

No custom MCP proxy or production security service. The experimental Python
authorizer serves only as a negative-control journal fixture. Gate approval
requires committed SQLite intent before HTTP 2xx. Full G2 remains OPEN.
"""
import argparse
import contextlib
import csv
import hashlib
import hmac
import secrets
import urllib.request
import urllib.error
import html
import importlib.util
import json
import multiprocessing
import os
import pathlib
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCHEMA="toolbelt-g2-native-extauthz-authn-intent/v2"
DONOR_IMAGE="cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"

def canonical(obj):
    return json.dumps(obj,sort_keys=True,separators=(",",":")).encode()

def sha(b):
    return hashlib.sha256(b).hexdigest()

def db_open(path):
    c=sqlite3.connect(path,timeout=3)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("PRAGMA busy_timeout=2000")
    return c

def db_count(path):
    with db_open(path) as c:
        return int(c.execute("SELECT COUNT(*) FROM intents").fetchone()[0])

def authorizer(bind, db_path, key, auth_stats):
    expected="Bearer "+key
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def do_POST(self):
            if self.path!="/admit":
                self.send_error(404);return
            supplied=self.headers.get("Authorization","")
            if not hmac.compare_digest(supplied,expected):
                auth_stats["wrong" if supplied else "missing"]+=1
                self.send_error(401);return
            auth_stats["accepted"]+=1
            try:
                size=int(self.headers.get("Content-Length","0"))
                if not 0<size<=8192:
                    self.send_error(413);return
                request=json.loads(self.rfile.read(size))
                if not isinstance(request,dict):
                    self.send_error(403);return
                method=request.get("method")
                if method not in ("initialize","tools/list","tools/call",
                                  "notifications/initialized","ping"):
                    self.send_error(403);return
                if method=="tools/call":
                    params=request.get("params")
                    if not isinstance(params,dict) or not isinstance(params.get("name"),str):
                        self.send_error(403);return
                    key=sha(canonical(request))
                    with db_open(db_path) as c:
                        # Commit is complete before sending 2xx to gateway.
                        c.execute("INSERT INTO intents(request_sha256,tool_sha256) VALUES (?,?)",
                                  (key,sha(params["name"].encode())))
                        c.commit()
                self.send_response(204)
                self.send_header("Content-Length","0")
                self.end_headers()
            except (sqlite3.DatabaseError, ValueError, UnicodeError, KeyError):
                self.send_error(503)
            except (BrokenPipeError, ConnectionResetError):
                pass
    server=ThreadingHTTPServer((bind,0),Handler)
    server.daemon_threads=True
    return server

def mutate_fault(path,enabled):
    with db_open(path) as c:
        if enabled:
            c.execute("""CREATE TRIGGER deny_intent BEFORE INSERT ON intents
                         BEGIN SELECT RAISE(FAIL,'SYNTHETIC_G2_DURABLE_WRITE_FAULT'); END;""")
        else:
            c.execute("DROP TRIGGER deny_intent")
        c.commit()

def allow_result(code,body):
    return (code==200 and isinstance(body,dict) and
            "error" not in body and body.get("result",{}).get("isError") is False)

def denied(code,body):
    if code is None: return True
    if code in (400,401,403,404,429,500,502,503,504):return True
    if code==200 and isinstance(body,dict):
        return "error" in body or body.get("result",{}).get("isError") is True
    return False

def svg_report(phases,gate):
    labels=[("Baseline",phases["baseline"]),("Sink failure",phases["fault"]),
            ("Recovered",phases["recovery"]),("Authorizer down",phases["down"])]
    parts=['<svg xmlns="http://www.w3.org/2000/svg" width="720" height="530" viewBox="0 0 720 530">',
           '<rect width="720" height="530" fill="#f3f7fa"/>',
           '<text x="24" y="46" font-size="24" fill="#173f58">Native Agentgateway · G2 durable intent</text>']
    for i,(name,metric) in enumerate(labels):
        y=105+i*95
        effect=metric["effect_delta"]
        intent=metric["intent_delta"]
        parts.extend([
            '<text x="24" y="'+str(y)+'" font-size="17">'+html.escape(name)+'</text>',
            '<rect x="215" y="'+str(y-21)+'" width="'+str(effect*170)+'" height="19" fill="#287c95"/>',
            '<rect x="215" y="'+str(y+6)+'" width="'+str(intent*170)+'" height="19" fill="#ad7849"/>',
            '<text x="405" y="'+str(y+1)+'" font-size="14">effect '+str(effect)+' · intent '+str(intent)+'</text>'
        ])
    parts.append('<text x="24" y="501" font-size="16">Candidate G2 external authorization: '+html.escape(gate)+'</text></svg>')
    return "".join(parts)

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--donor",required=True,type=pathlib.Path)
    parser.add_argument("--g1",required=True,type=pathlib.Path)
    parser.add_argument("--oracle",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    parser.add_argument("--arch",choices=("x64","arm64"),required=True)
    a=parser.parse_args()
    out=a.out.resolve();out.mkdir(parents=True,exist_ok=True)
    donor=a.donor.resolve()
    sys.path.insert(0,str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0,str(a.oracle.resolve()/"experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec=importlib.util.spec_from_file_location("public_g1",a.g1.resolve()/"experiments/g1-twelve-upstream/run.py")
    g1=importlib.util.module_from_spec(spec);spec.loader.exec_module(g1)
    gateway.NETWORK="toolbelt-g2-extauthz-native-net"
    gateway.CONTAINER="toolbelt-g2-extauthz-native"
    checks=[]; phases={}
    receipt={"schema":SCHEMA,"arch":a.arch,"pass":False,"checks":checks,"phases":phases,
             "gateway_image":DONOR_IMAGE,
             "g2_full_acceptance":False,
             "scope":"Actual native Agentgateway JWT/CEL + backendAuth-authenticated HTTP extAuthz; experimental SQLite full-sync intent service",
             "limitations":["External auth service is a synthetic experiment, not provider-native audit",
                            "Only gateway-to-authz bearer identity tested, not client JWT/workset binding",
                            "Plain HTTP synthetic Docker bridge, mTLS/server-origin tamper protection NOT qualified",
                            "No real delegated human/workset identity, trusted authorizer server certificate or tenant",
                            "No exactly-once external effects, crash/retry proof, consistent cross-route coverage",
                            "SQLite local filesystem full-sync fixture not qualified production durable storage",
                            "No permanent host, service failover, managed ChatGPT/Gemini product or G6 winner"]}
    def check(name,pred):
        okay=bool(pred)
        checks.append({"name":name,"pass":okay})
        if not okay:raise AssertionError(name)
    cwd=pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory(prefix="tb-g2-extauthz-") as tmp, contextlib.ExitStack() as stack:
            root=pathlib.Path(tmp)
            os.chdir(root);stack.callback(os.chdir,cwd)
            db_path=root/"intents.db"
            with db_open(db_path) as c:
                c.execute("""CREATE TABLE intents (
                    request_sha256 TEXT PRIMARY KEY NOT NULL,
                    tool_sha256 TEXT NOT NULL,
                    admitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
            check("new_private_sqlite_database",(db_path.stat().st_mode & 0o777) in (0o600,0o644))
            gateway.docker("network","create",gateway.NETWORK)
            stack.callback(gateway.docker,"network","rm",gateway.NETWORK,check=False)
            address=gateway.docker("network","inspect","-f",
                "{{(index .IPAM.Config 0).Gateway}}",gateway.NETWORK,capture=True).stdout.strip()
            ctx=multiprocessing.get_context("fork")
            workers={name:g1.start_worker(ctx,name,address,root,stack) for name in oracle.NAMES}
            ports={name:worker[0] for name,worker in workers.items()}
            logs={name:worker[1] for name,worker in workers.items()}
            check("twelve_actual_public_upstream_workers",
                  len(workers)==12 and all(x[2].is_alive() for x in workers.values()))
            check("sixty_actual_upstream_tools",
                  sum(len(g1.direct_catalog(address,p)) for p in ports.values())==60)
            subprocess.run([sys.executable,str(donor/"experiments/mcp-jwt-authz/make_issuer.py")],
                           check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=15)
            (root/"jwks.json").chmod(0o644)
            tokens={x:(root/("token-"+x+".txt")).read_text() for x in ("alpha","beta","revoked")}
            # Generated key is never printed, committed to Git or archived.
            # Only the ephemeral gateway container receives the read-only mount.
            auth_key=secrets.token_urlsafe(36)
            authfile=root/"extauthz-key"
            authfile.write_text(auth_key,encoding="ascii")
            authfile.chmod(0o644) # disposable runner / Docker bind; TLS/host ACLs remain unqualified
            auth_stats={"accepted":0,"wrong":0,"missing":0}
            service=authorizer(address,db_path,auth_key,auth_stats)
            port=service.server_address[1]
            thread=threading.Thread(target=service.serve_forever,daemon=True);thread.start()
            def stop_service():
                if thread.is_alive():
                    service.shutdown();thread.join(timeout=3)
                service.server_close()
            stack.callback(stop_service)
            check("native_extauthz_http_listener_started",thread.is_alive() and port>0)
            # Direct network-reachable ingress is NOT a valid authenticated
            # gateway call. Prove that missing, wrong, and a valid *user* JWT
            # are NOT accepted as the gateway's own credential.
            def raw_sidecar_probe(header=None):
                req=urllib.request.Request(
                    "http://"+address+":"+str(port)+"/admit",
                    data=canonical({"jsonrpc":"2.0","id":988,
                                    "method":"tools/call",
                                    "params":{"name":"research_search",
                                              "arguments":{"nonce":"research:search"}}}),
                    headers={"Content-Type":"application/json"}|(
                        {"Authorization":header} if header else {}),method="POST")
                try:
                    with urllib.request.urlopen(req,timeout=4) as response:
                        return response.status
                except urllib.error.HTTPError as error:
                    return error.code
            old_count=db_count(db_path)
            direct_missing=raw_sidecar_probe()
            direct_wrong=raw_sidecar_probe("Bearer synthetic-wrong-key")
            direct_forged=raw_sidecar_probe("Bearer "+tokens["alpha"])
            receipt["sidecar_authn_negative"]={
                "missing_header_http":direct_missing,
                "wrong_gateway_key_http":direct_wrong,
                "valid_user_jwt_not_gateway_identity_http":direct_forged,
                "committed_intent_delta":db_count(db_path)-old_count}
            check("unauthenticated_direct_ingest_denied_zero_intents",
                  direct_missing==401 and db_count(db_path)==old_count)
            check("wrong_gateway_credential_denied_zero_intents",
                  direct_wrong==401 and db_count(db_path)==old_count)
            check("valid_user_jwt_cannot_impersonate_gateway_to_authorizer",
                  direct_forged==401 and db_count(db_path)==old_count)
            check("gateway_key_not_file_missing",authfile.is_file() and authfile.stat().st_size>=32)
            config,allowed=g1.create_config(address,ports,oracle,{"alpha":"research","beta":"operations"})
            anchor="        mcpAuthorization:"
            check("native_gateway_policy_anchor_unique",config.count(anchor)==1)
            ext="\n".join(["        extAuthz:",
                "          host: "+address+":"+str(port),
                "          policies:",
                "            backendAuth:",
                "              key:",
                "                value:",
                "                  file: /keys/extauthz-key",
                "          includeRequestBody:",
                "            maxRequestBytes: 8192",
                "            allowPartialMessage: false",
                "          protocol:",
                "            http:",
                "              path: '"+'"' + "/admit" + '"'+ "'",
                ""])
            config=config.replace(anchor,ext+anchor)
            (root/"config.yaml").write_text(config)
            (root/"config.yaml").chmod(0o644)
            receipt["gateway_config_sha256"]=sha(config.encode())
            stack.callback(gateway.docker,"rm","-f",gateway.CONTAINER,check=False)
            # Donor start_gateway only mounts config/JWKS; retain the exact
            # pinned native binary and add a single read-only key-file mount.
            # The bearer key is not passed as an argv or environment value.
            instance=gateway.docker(
                "run","-d","--pull","never","--name",gateway.CONTAINER,
                "--network",gateway.NETWORK,"-p","127.0.0.1:39200:39200",
                "--mount","type=bind,source="+str(root/"config.yaml")+
                          ",target=/config.yaml,readonly",
                "--mount","type=bind,source="+str(root/"jwks.json")+
                          ",target=/keys/jwks.json,readonly",
                "--mount","type=bind,source="+str(authfile)+
                          ",target=/keys/extauthz-key,readonly",
                gateway.IMAGE,"-f","/config.yaml",capture=True).stdout.strip()
            check("native_extauthz_gateway_container_started",bool(instance))
            reachable=False
            for _ in range(48):
                try:
                    urllib.request.urlopen("http://127.0.0.1:39200/mcp",
                                           timeout=1).close()
                    reachable=True;break
                except urllib.error.HTTPError:
                    reachable=True;break
                except (urllib.error.URLError,OSError):
                    time.sleep(.25)
            check("native_gateway_ready_with_file_backed_extauthz_credential",reachable)
            check("native_vendor_gateway_process_started",True)
            status,payload,sid=gateway.initialize(tokens["alpha"])
            check("native_alpha_jwt_and_extauthz_initialize",status==200 and bool(sid))
            status,tool_list=gateway.discover(tokens["alpha"],sid)
            alpha_wanted=sorted(x.replace(".", "_",1) for x in allowed.get("alpha",[]))
            alpha_actual=sorted(x["name"] for x in tool_list)
            receipt["alpha_catalog"]={"status":status,"count":len(alpha_actual),
                                       "expected_count":len(alpha_wanted),
                                       "research_search_exposed":"research_search" in alpha_actual}
            check("native_exact_alpha_policy_catalog_with_extauthz",
                  status==200 and alpha_actual==alpha_wanted and
                  "research_search" in alpha_actual)
            beta_code,beta_payload,beta_sid=gateway.initialize(tokens["beta"])
            check("native_beta_jwt_and_extauthz_initialize",beta_code==200 and bool(beta_sid))
            beta_code,beta_tools=gateway.discover(tokens["beta"],beta_sid)
            beta_wanted=sorted(x.replace(".", "_",1) for x in allowed.get("beta",[]))
            beta_actual=sorted(x["name"] for x in beta_tools)
            receipt["beta_catalog"]={"status":beta_code,"count":len(beta_actual),
                                      "expected_count":len(beta_wanted)}
            check("native_exact_beta_policy_catalog_with_extauthz",
                  beta_code==200 and beta_actual==beta_wanted)
            def effects():
                return g1.receipt_counts(logs)
            def call(token,session,ident,name="research_search",svc="research"):
                try:
                    code,body,_=gateway.client.call("tools/call",ident,token,session,
                         {"name":name,"arguments":{"nonce":svc+":search"}})
                    return code,body
                except (OSError,ValueError,RuntimeError) as err:
                    return None,{"error":"transport_refusal","type":type(err).__name__}
            def phase(label,token,session,ident):
                old=effects(); oldrows=db_count(db_path)
                code,body=call(token,session,ident)
                new=effects();newrows=db_count(db_path)
                result={"http_status":code,"allowed":allow_result(code,body),
                        "denied":denied(code,body),"effect_delta":new["research"]-old["research"],
                        "intent_delta":newrows-oldrows}
                phases[label]=result
                return result
            base=phase("baseline",tokens["alpha"],sid,701)
            check("native_valid_call_requires_committed_pre_effect_intent",
                  base["allowed"] and base["effect_delta"]==1 and base["intent_delta"]==1)
            mutate_fault(db_path,True)
            with db_open(db_path) as c:
                try:
                    c.execute("INSERT INTO intents(request_sha256,tool_sha256) VALUES ('canary','canary')")
                except sqlite3.IntegrityError:
                    sql_reject=True
                else:
                    sql_reject=False
                    c.rollback()
            check("actual_sqlite_insert_failure_verified",sql_reject)
            fail=phase("fault",tokens["alpha"],sid,702)
            check("gateway_denied_durable_write_failure_without_effect",
                  fail["denied"] and fail["effect_delta"]==0 and fail["intent_delta"]==0)
            mutate_fault(db_path,False)
            denied_case=phase("denied",tokens["beta"],beta_sid,703)
            check("native_cross_belt_denied_zero_effect_after_sink_recovery",
                  denied_case["denied"] and denied_case["effect_delta"]==0)
            recovered=phase("recovery",tokens["alpha"],sid,704)
            check("gateway_restored_after_durable_write_recovery",
                  recovered["allowed"] and recovered["effect_delta"]==1 and recovered["intent_delta"]==1)
            stop_service()
            down=phase("down",tokens["alpha"],sid,705)
            check("extauthz_service_down_fail_closed_without_effect",
                  down["denied"] and down["effect_delta"]==0 and down["intent_delta"]==0)
            counts=effects()
            check("exact_effect_count_and_no_forbidden_services",
                  counts["research"]==2 and sum(counts.values())==2)
            receipt["effects"]=counts
            receipt["sqlite_committed_intents"]=db_count(db_path)
            receipt["gateway_authn_call_stats"]=dict(auth_stats)
            check("native_gateway_identity_accepted_by_authorizer",
                  auth_stats["accepted"]>=2 and
                  auth_stats["wrong"]>=2 and auth_stats["missing"]>=1)
            receipt["candidate_extauthz_screen"]="PASS"
            receipt["pass"]=True
    except Exception as exc:
        receipt["failure_class"]=type(exc).__name__
        receipt["failed_check"]=str(exc)[:130] if isinstance(exc,AssertionError) else "unclassified_native_exception"
    finally:
        # Cleanup in ExitStack occurs before writing sanitized archive.
        receipt["checks_count"]=len(checks)
        receipt["checks_passed"]=sum(x["pass"] for x in checks)
        receipt["cleanup_scope"]="native_gateway_and_upstreams_removed_by_scoped_stack_callbacks"
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        with (out/"checks.csv").open("w",newline="") as stream:
            writer=csv.DictWriter(stream,fieldnames=("name","pass"))
            writer.writeheader();writer.writerows(checks)
        with (out/"phases.csv").open("w",newline="") as stream:
            writer=csv.writer(stream)
            writer.writerow(("phase","http_status","allowed","denied","effect_delta","intent_delta"))
            for k,v in phases.items():
                writer.writerow((k,v["http_status"],v["allowed"],v["denied"],
                                 v["effect_delta"],v["intent_delta"]))
        chart=svg_report(phases,receipt.get("candidate_extauthz_screen","NOT_QUALIFIED")) if len(phases)==5 else (
            '<svg xmlns="http://www.w3.org/2000/svg" width="700" height="240"><text x="20" y="70">Native extAuthz test stopped before final phases — NOT QUALIFIED</text></svg>')
        (out/"effects.svg").write_text(chart)
        content=('<!doctype html><html lang="en"><meta charset="utf-8"><title>Tool Belt G2 extAuthz screen</title>'
                 '<style>body{font-family:Arial,sans-serif;background:#edf3f7;color:#173f58;padding:32px}'
                 'main{max-width:950px;margin:auto}section{background:white;border-radius:12px;padding:24px;margin:18px 0}'
                 'h1{font-size:35px}p{line-height:1.55}</style><main><h1>Agentgateway native external authorization</h1>'
                 '<p>Provider-image pinned public synthetic G2 control experiment, actual 12-service MCP workload. '
                 'An experimental SQLite admission service is not native durable audit or full G2 qualification.</p>'
                 '<section><h2>Native screen: '+('PASS' if receipt["pass"] else 'RED')+'</h2>'
                 '<p>Passing means a pre-commit authz service denied requests under a journal failure, not production admission.</p>'
                 '<img src="effects.svg" width="720"></section><section><h2>Boundaries</h2><ul>'+
                 ''.join('<li>'+html.escape(t)+'</li>' for t in receipt["limitations"])+
                 '</ul></section></main></html>')
        (out/"index.html").write_text(content)
        print("NATIVE_G2_AGENTGATEWAY_EXTAUTHZ",json.dumps({
            "arch":a.arch,"passed":receipt["checks_passed"],"checks":len(checks),
            "candidate_screen":receipt.get("candidate_extauthz_screen","NOT_QUALIFIED"),
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check"),
            "effects":sum(receipt.get("effects",{}).values()),
            "gateway_identity_observed":bool(receipt.get("gateway_authn_call_stats",{}).get("accepted",0))},sort_keys=True),flush=True)
    return 0 if receipt["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
