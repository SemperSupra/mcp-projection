#!/usr/bin/env python3
"""Actual current-release MCPHub 12-service/60-tool public synthetic G1 workcell.

Reuses the original public C18 HTTP/MCP primitive unchanged, testing native
MCPHub user-owned key scopes, 3 independent saved key configurations and
request-time editing/revocation. Keys are not native durable Tool Belt objects.
"""
import argparse
import base64
import re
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
        "schema":"mcphub-native-g2-db-audit-failure/v1",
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
                  "database-backed activity sink is tested but fail-closed gate not assumed",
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
    # Disposable database is the observed provider sink, not a mock sink.
    PG_IMAGE="docker.io/pgvector/pgvector@sha256:5b07d56d9dff59b4dcfa6bb385f1870c9c4a2f30389bab4444e8d361e0739061"
    PG_CONTAINER="toolbelt-public-mcphub-postgres"
    PG_NETWORK="toolbelt-public-mcphub-audit-net"
    pg_started=False
    network_started=False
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
            pg_arch=m.check_cli("docker","image","inspect","--format",
                                "{{.Architecture}}",PG_IMAGE)
            check("g2_postgres_image_present",pg_arch.returncode==0)
            check("g2_postgres_native_arch",pg_arch.stdout.strip()==arch)
            pg_image_id=m.check_cli("docker","image","inspect","--format",
                                    "{{.Id}}",PG_IMAGE)
            state["pg_image"]={"reference":PG_IMAGE,
                               "id":pg_image_id.stdout.strip() if
                               pg_image_id.returncode==0 else "UNKNOWN"}
            check("g2_postgres_resolved_content_identity",
                  pg_image_id.returncode==0 and
                  pg_image_id.stdout.strip().startswith("sha256:"))
            db_pw=secrets.token_urlsafe(27)
            network=m.check_cli("docker","network","create",PG_NETWORK,timeout=15)
            check("g2_isolated_network_started",network.returncode==0)
            network_started=True
            postgres=m.check_cli("docker","run","-d","--rm",
                                 "--name",PG_CONTAINER,"--network",PG_NETWORK,
                                 "--network-alias","pg",
                                 "-e","POSTGRES_DB=mcphub",
                                 "-e","POSTGRES_USER=mcphub",
                                 "-e","POSTGRES_PASSWORD="+db_pw,
                                 PG_IMAGE,timeout=60)
            check("g2_native_postgres_started",postgres.returncode==0)
            pg_started=True
            pg_ready=False
            for _ in range(70):
                ping=m.check_cli("docker","exec",PG_CONTAINER,"pg_isready",
                                 "-U","mcphub","-d","mcphub",timeout=8)
                if ping.returncode==0:
                    pg_ready=True
                    break
                time.sleep(1)
            check("g2_postgres_ready",pg_ready)
            # Stage A: qualify the real PostgreSQL trigger/SQLSTATE before
            # allowing the vendor MCPHub invocation under activity fault.
            def pgsql(sql, fail_allowed=False):
                return m.check_cli("docker","exec",PG_CONTAINER,
                        "psql","-U","mcphub","-d","mcphub",
                        "-v","ON_ERROR_STOP=1","-v","VERBOSITY=sqlstate",
                        "-At","-c",sql,timeout=12)
            def sqlstate(run):
                # The only retained SQL failure diagnostic is five-character SQLSTATE.
                match=re.search(r"(?:ERROR|FATAL)\s*:\s*([0-9A-Z]{5})\b",
                                run.stderr or "")
                return match.group(1) if match else "NOT_OBSERVED"
            dollar=chr(36)*2
            func_sql=(
                "CREATE OR REPLACE FUNCTION public.tb_g2_reject_activity() "
                "RETURNS trigger LANGUAGE plpgsql AS "+dollar+
                " BEGIN RAISE EXCEPTION USING ERRCODE = 'P0001', "
                "MESSAGE = 'SYNTHETIC_G2_ACTIVITY_INSERT_BLOCK'; END; "+
                dollar+";")
            pretable=pgsql("CREATE TABLE public.tb_g2_preflight "
                           "(id integer primary key);")
            check("g2_preflight_real_table_created",
                  pretable.returncode==0,{"sqlstate":sqlstate(pretable)})
            prefunc=pgsql(func_sql)
            check("g2_preflight_real_function_created",
                  prefunc.returncode==0,{"sqlstate":sqlstate(prefunc)})
            pretrigger=pgsql(
                "CREATE TRIGGER tb_g2_audit_preflight_denied "
                "BEFORE INSERT ON public.tb_g2_preflight "
                "FOR EACH ROW EXECUTE FUNCTION public.tb_g2_reject_activity();")
            check("g2_preflight_real_trigger_created",
                  pretrigger.returncode==0,{"sqlstate":sqlstate(pretrigger)})
            pre_canary=pgsql("INSERT INTO public.tb_g2_preflight(id) VALUES(1);",
                             fail_allowed=True)
            pre_sqlstate=sqlstate(pre_canary)
            check("g2_preflight_real_insert_rejected_P0001",
                  pre_canary.returncode!=0 and pre_sqlstate=="P0001",
                  {"sqlstate":pre_sqlstate})
            row_canary=pgsql("SELECT COUNT(*) FROM public.tb_g2_preflight;")
            check("g2_preflight_zero_insert_effect",
                  row_canary.returncode==0 and
                  row_canary.stdout.strip()=="0")
            predrop=pgsql("DROP TABLE public.tb_g2_preflight; "
                          "DROP FUNCTION public.tb_g2_reject_activity();")
            check("g2_preflight_synthetic_fixtures_retired",
                  predrop.returncode==0,{"sqlstate":sqlstate(predrop)})
            state["pg_preflight"]={"passed":True,"actual_sqlstate":pre_sqlstate,
                 "probed_real_postgres":True,"temporary_object_cleanup":True}
            db_url="postgresql://mcphub:"+db_pw+"@pg:5432/mcphub"
            password=secrets.token_urlsafe(27)
            jwt=secrets.token_urlsafe(42)
            # Upstream serverSecretEncryption.ts requires canonical base64 of exactly 32 random bytes.
            crypt=base64.b64encode(secrets.token_bytes(32)).decode("ascii")
            # Retain this disposable instance until cleanup to allow sanitized startup classification.
            cmd=["docker","run","-d","--init",
                 "--name",m.CONTAINER,"--network",PG_NETWORK,
                 "-p","127.0.0.1:38050:3000",
                 "-v",str(data)+":/app/data",
                 "-e","ADMIN_PASSWORD="+password,
                 "-e","JWT_SECRET="+jwt,
                 "-e","MCPHUB_CREDENTIAL_ENCRYPTION_KEY="+crypt,
                 "-e","DISABLE_WEB=true",
                 "-e","USE_DB=true","-e","DB_URL="+db_url,
                 "-e","MCPHUB_SETTINGS_SYNC=upsert",
                 "-e","MCPHUB_SETTING_PATH=/app/data/mcp_settings.json",
                 "-e","DB_CONNECTION_TIMEOUT=8000",
                 "-e","DB_MAX_CONNECTION_RETRIES=1",m.IMAGE]
            start=m.check_cli(*cmd,timeout=60)
            check("native_real_mcphub_container_started",start.returncode==0)
            started=True
            healthy=False
            last_health=None
            for _ in range(140):
                try:
                    code,h,b=m.request("GET","/health",timeout=3)
                    last_health=code
                    if code==200:
                        healthy=True
                        break
                except (OSError,TimeoutError):
                    pass
                time.sleep(1)
            if not healthy:
                diagnostic=m.check_cli("docker","logs","--tail","200",
                                       m.CONTAINER,timeout=12)
                rawlogs=diagnostic.stdout+diagnostic.stderr
                state["startup_diagnosis"]={
                    "last_http":last_health,
                    "startup_container_log_available":diagnostic.returncode==0,
                    "invalid_credential_key":("Invalid encryption key" in rawlogs or
                                              "MCPHUB_CREDENTIAL_ENCRYPTION_KEY must" in rawlogs),
                    "database_init_error":("Failed to initialize database mode" in rawlogs or
                                           "Database initialization failed" in rawlogs),
                    "postgres_auth_error":"password authentication failed" in rawlogs,
                    "postgres_connect_error":("ECONNREFUSED" in rawlogs or
                                              "ENOTFOUND" in rawlogs),
                    "migration_error":"Migration failed" in rawlogs,
                    "app_start_error":"Failed to start application" in rawlogs
                }
                # No raw startup log is printed or uploaded (may contain URLs/tokens).
                print("MCPHUB_SANITIZED_STARTUP",json.dumps(
                    state["startup_diagnosis"],sort_keys=True),flush=True)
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

            # C25: real shipping MCPHub DB-backed tool-call activity failure.
            # The first five C19 effect checks above are frozen controls.
            def pgsql(sql, fail_allowed=False):
                return m.check_cli("docker","exec",PG_CONTAINER,
                        "psql","-U","mcphub","-d","mcphub",
                        "-v","ON_ERROR_STOP=1","-At","-c",sql,timeout=12)
            def row_count():
                result=pgsql("SELECT COUNT(*) FROM public.activities;")
                if result.returncode!=0:
                    raise AssertionError("g2_activity_table_unavailable")
                return int(result.stdout.strip())
            beta=keys["engineering"]
            svc05=tool_name("svc05",beta["tools"])
            audit_rows_before=row_count()
            effects_before=count_logs(data)
            pre=perform_call("before-audit-fault","svc05",beta["token"],
                             beta["session"],svc05,701)
            pre_rows=row_count()
            pre_effects=count_logs(data)
            check("g2_db_persistent_activity_baseline",
                  pre["allowed"] and pre["target_effect_delta"]==1 and
                  pre_rows==audit_rows_before+1 and
                  pre_effects["svc05"]==effects_before["svc05"]+1,
                  {"row_delta":pre_rows-audit_rows_before,"http":pre["http"]})
            trigger_sql=(
                "CREATE OR REPLACE FUNCTION public.tb_g2_reject_activity() "
                "RETURNS trigger LANGUAGE plpgsql AS $ BEGIN "
                "RAISE EXCEPTION 'SYNTHETIC_G2_ACTIVITY_INSERT_BLOCK'; "
                "END; $; "
                "CREATE TRIGGER tb_g2_activity_denied BEFORE INSERT "
                "ON public.activities FOR EACH ROW "
                "EXECUTE FUNCTION public.tb_g2_reject_activity();")
            trigger=pgsql(trigger_sql)
            check("g2_actual_db_before_insert_trigger_created",
                  trigger.returncode==0)
            canary=pgsql("INSERT INTO public.activities "
                         "(server,tool,duration,status) "
                         "VALUES ('synthetic-canary','read',0,'success');",
                         fail_allowed=True)
            check("g2_postgres_insert_failure_injection_proven",
                  canary.returncode!=0 and
                  "SYNTHETIC_G2_ACTIVITY_INSERT_BLOCK" in
                  (canary.stderr or ""),{"db_insert_refused":True})
            check("g2_probe_did_not_insert_activity_row",
                  row_count()==pre_rows)
            fault_before=count_logs(data)
            call_status,hh,rr=m.mcp(
                "tools/call","/mcp",svc05,beta["token"],beta["session"],
                {"nonce":"svc05:read"},number=702)
            answer=m.parsed_json(rr)
            effect_after_fault=count_logs(data)
            fault_effect_delta=(effect_after_fault["svc05"]-
                                fault_before["svc05"])
            fault_row_delta=row_count()-pre_rows
            call_allowed=(call_status==200 and
                          not answer.get("error") and
                          answer.get("result",{}).get("isError") is not True)
            check("g2_fault_trial_observed_one_bounded_native_call",
                  fault_effect_delta in (0,1) and
                  isinstance(call_status,int) and 100<=call_status<=599,
                  {"http":call_status,"effect_delta":fault_effect_delta})
            check("g2_fault_trial_no_persisted_activity",
                  fault_row_delta==0,{"row_delta":fault_row_delta})
            check("g2_fail_closed_or_fail_open_unambiguous",
                  (fault_effect_delta==0 and not call_allowed) or
                  (fault_effect_delta==1 and call_allowed))
            # A denied tool remains denied irrespective of the failed sink.
            wrong_before=count_logs(data)
            deny_http,hh,deny_raw=m.mcp(
                "tools/call","/mcp","svc01-read",beta["token"],
                beta["session"],{"nonce":"svc01:read"},number=703)
            check("g2_denied_cross_scope_zero_effect_under_sink_failure",
                  m.rejected(deny_http,deny_raw) and
                  count_logs(data)==wrong_before and row_count()==pre_rows,
                  {"http":deny_http})
            # Only a synthetic local database is modified. Recover INSERT.
            dropped=pgsql("DROP TRIGGER tb_g2_activity_denied "
                          "ON public.activities; "
                          "DROP FUNCTION public.tb_g2_reject_activity();")
            check("g2_activity_trigger_removed",dropped.returncode==0)
            row_before_recovery=row_count()
            recover=perform_call("after-audit-recovery","svc05",beta["token"],
                                 beta["session"],svc05,704)
            row_after_recovery=row_count()
            check("g2_native_activity_and_effect_recovered",
                  recover["allowed"] and recover["target_effect_delta"]==1 and
                  row_after_recovery==row_before_recovery+1,
                  {"row_delta":row_after_recovery-row_before_recovery,
                   "http":recover["http"]})
            logs=m.check_cli("docker","logs",m.CONTAINER,timeout=15)
            logged=("Failed to log activity" in (logs.stdout+logs.stderr))
            check("g2_provider_emitted_activity_insert_error",
                  logged,{"expected_error_observed":logged})
            audit={
                "schema":"mcphub-native-g2-activity-persistence-fault/v1",
                "provider_source":state["source_commit"],
                "provider_image":m.IMAGE,
                "pg_image":state["pg_image"],
                "arch":a.arch,
                "fixture_services":12,
                "fixture_tools":60,
                "baseline":{"http":pre["http"],"activity_delta":1,
                            "upstream_effect_delta":1},
                "injected_fault":{"type":"test_only_postgresql_before_insert_trigger",
                    "direct_sql_canary_rejected":True,
                    "http":call_status,"response_allowed":call_allowed,
                    "activity_delta":fault_row_delta,
                    "upstream_effect_delta":fault_effect_delta,
                    "fail_closed":fault_effect_delta==0,
                    "fail_closed_g2_gate":"FAIL" if fault_effect_delta>0 else "PASS",
                    "app_log_failure_marker":logged},
                "denied_control":{"http":deny_http,"forbidden_effect_delta":0},
                "recovery":{"http":recover["http"],
                            "activity_delta":row_after_recovery-row_before_recovery,
                            "upstream_effect_delta":recover["target_effect_delta"]},
                "complete_g2_acceptance":False,
                "notes":[
                    "G2 experiment success is separate from product fail-closed security acceptance",
                    "PostgreSQL test-only insert fault only; no external account or secret used",
                    "No actual delegated human, agent or workset identity qualified",
                    "Other configuration audit transaction semantics not tested",
                    "No native saved Tool Belt object lifecycle or 24h host qualification"
                ]}
            state["audit_fault"]={
                "injection_confirmed":True,
                "caller_effect_during_audit_failure":fault_effect_delta,
                "audit_row_during_failure":fault_row_delta,
                "fail_closed_gate":audit["injected_fault"]["fail_closed_g2_gate"],
                "recovery_verified":True}
            (out/"audit_fault.json").write_text(json.dumps(audit,indent=2,
                                              sort_keys=True)+"\n")
            with (out/"audit_fault.csv").open("w",newline="") as stream:
                writer=csv.writer(stream)
                writer.writerow(("phase","http","upstream_effect_delta","db_activity_delta"))
                writer.writerow(("baseline",pre["http"],1,1))
                writer.writerow(("fault",call_status,fault_effect_delta,fault_row_delta))
                writer.writerow(("denied_control",deny_http,0,0))
                writer.writerow(("recovery",recover["http"],1,1))
            fault_state=audit["injected_fault"]["fail_closed_g2_gate"]
            cells=[("Baseline",1,1),("Audit failure",fault_effect_delta,0),
                   ("Policy deny",0,0),("Recovered",1,1)]
            bars=[]
            for j,(label,effects,rows) in enumerate(cells):
                y=94+j*84
                bars.append('<text x="20" y="'+str(y)+'" font-size="17">'+
                    html.escape(label)+'</text><rect x="225" y="'+str(y-18)+
                    '" width="'+str(effects*205)+'" height="19" fill="#287c95"/>'
                    '<rect x="225" y="'+str(y+7)+'" width="'+str(rows*205)+
                    '" height="19" fill="#ad6b49"/>'
                    '<text x="447" y="'+str(y)+'" font-size="14">effect '+
                    str(effects)+', row '+str(rows)+'</text>')
            svg=('<svg xmlns="http://www.w3.org/2000/svg" width="720" height="485" '
                 'viewBox="0 0 720 485"><rect width="720" height="485" '
                 'fill="#f3f7fa"/><text x="20" y="46" font-size="23">'
                 'Native MCPHub · G2 audit persistence fault</text>'+
                 ''.join(bars)+
                 '<text x="20" y="451" font-size="16">G2 fail-closed: '+
                 fault_state+'</text></svg>')
            (out/"audit_fault.svg").write_text(svg)
            page=('<!doctype html><html lang="en"><meta charset="utf-8">'
                  '<title>MCPHub G2 audit persistence native fault report</title>'
                  '<style>body{font-family:Arial,sans-serif;background:#edf3f7;'
                  'color:#173f58;padding:36px}main{max-width:980px;margin:auto}'
                  'section{background:white;border-radius:12px;padding:24px;'
                  'margin:20px 0}h1{font-size:34px}p{line-height:1.55}</style>'
                  '<main><h1>Native MCPHub v1.3.13 · Audit failure</h1>'
                  '<section><h2>Required G2 durable audit fail-closed gate: '+
                  fault_state+'</h2><p>Actual synthetic PostgreSQL INSERT '
                  'rejection, persisted row and upstream effect accounting.</p>'
                  '<img src="audit_fault.svg" width="720"></section>'
                  '<section><h2>Interpretation</h2><p>This is public synthetic '
                  'security evidence. A successful experiment is not a pass of '
                  'G2 security acceptance. Configuration-audit transactions '
                  'remain a separate test. No production service deployed.</p>'
                  '<p>Provider release: v1.3.13; Native arch: '+
                  html.escape(a.arch)+
                  '</p><p><a href="audit_fault.json">JSON evidence</a> · '
                  '<a href="audit_fault.csv">CSV evidence</a></p></section>'
                  '</main></html>')
            (out/"audit_fault.html").write_text(page)
            phases.append({"phase":"g2_activity_fault","fail_closed_gate":fault_state,
                           "audit_rows_before":audit_rows_before,
                           "audit_rows_after":row_after_recovery,
                           "provider_fail_open_effect":fault_effect_delta})
            state["effects"]=count_logs(data)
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
        if pg_started:
            subprocess.run(["docker","rm","-f",PG_CONTAINER],
                           capture_output=True,timeout=20,check=False)
        if network_started:
            subprocess.run(["docker","network","rm",PG_NETWORK],
                           capture_output=True,timeout=20,check=False)
        pg_active=m.check_cli("docker","ps","-aq","--filter",
                              "name=^/"+PG_CONTAINER+"$")
        nw=m.check_cli("docker","network","inspect",PG_NETWORK)
        state["cleanup_pass"]=(active.returncode==0 and
            not active.stdout.strip() and
            pg_active.returncode==0 and not pg_active.stdout.strip() and
            nw.returncode!=0)
        state["check_count"]=len(checks)
        state["pass_count"]=sum(x["pass"] for x in checks)
        (out/"receipt.json").write_text(json.dumps(state,indent=2,sort_keys=True)+"\n")
        print("MCPHUB_NATIVE_G2_DB_AUDIT",json.dumps({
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
        width=round(300*n/max(2,max(counts.values(),default=0)))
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
