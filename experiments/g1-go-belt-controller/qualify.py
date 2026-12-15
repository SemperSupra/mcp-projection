#!/usr/bin/env python3
"""Public G1 thin-Go-controller feasibility against the pinned native MCP gateway.

Controller is a *candidate* (Go stdlib), not selected production software.
Go owns only synthetic belt state; native Agentgateway JWT/CEL does data plane
enforcement after a FULL restart. Generated data/identities only.
"""
import argparse
import contextlib
import csv
import hashlib
import html
import importlib.util
import json
import multiprocessing
import os
import pathlib
import subprocess
import sys
import tempfile

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def denied(status, body):
    return (status in (401, 403) or
        (status in (400, 404) and bool(body.get("error"))) or
        (status == 200 and (
            bool(body.get("error")) or body.get("result", {}).get("isError") is True)))

def panel(phases):
    maximum=max(x["allowed"] for x in phases)
    bars=[]
    for i, x in enumerate(phases):
        y=105+i*95
        w=round(300*x["allowed"]/maximum)
        bars+= [
            f'<text x="25" y="{y}" fill="#173449" font-family="Arial" font-size="16">'
            f'{html.escape(x["name"])}</text>',
            f'<rect x="25" y="{y+16}" width="300" height="27" rx="6" fill="#dbeaf2"/>',
            f'<rect x="25" y="{y+16}" width="{w}" height="27" rx="6" fill="#227e98"/>',
            f'<text x="348" y="{y+37}" fill="#173449" font-family="Arial" font-size="15" '
            f'font-weight="bold">{x["allowed"]} allowed · {x["denied"]} denied</text>',
        ]
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="650" height="450" '
            'viewBox="0 0 650 450" role="img" aria-label="Go durable belt selection phases">'
            '<rect x="0" y="0" width="650" height="450" rx="15" fill="#f3f7fa"/>'
            '<text x="25" y="48" fill="#173449" font-family="Arial" font-size="25" '
            'font-weight="bold">G1 · Go belt controller feasibility</text>'
            + "".join(bars) +
            '<text x="25" y="428" fill="#536d80" font-size="14" font-family="Arial">'
            'External Go state; pinned native gateway restarted between epochs.</text></svg>')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--donor",type=pathlib.Path,required=True)
    parser.add_argument("--oracle",type=pathlib.Path,required=True)
    parser.add_argument("--g1",type=pathlib.Path,required=True)
    parser.add_argument("--binary",type=pathlib.Path,required=True)
    parser.add_argument("--out",type=pathlib.Path,required=True)
    a=parser.parse_args()
    donor,oracle_dir,g1_dir,binary,out = (a.donor.resolve(),a.oracle.resolve(),
        a.g1.resolve(),a.binary.resolve(),a.out.resolve())
    out.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0,str(oracle_dir/"experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec=importlib.util.spec_from_file_location("public_g1",g1_dir/
        "experiments/g1-twelve-upstream/run.py")
    g1=importlib.util.module_from_spec(spec);spec.loader.exec_module(g1)
    gateway.NETWORK="g1-go-control-plane-net"
    gateway.CONTAINER="g1-go-control-plane"
    checks,events,negative,phases=[],[],[],[]
    receipt={"schema":"g1-go-belt-controller-qualification/v1",
        "pass":False,"checks":checks,"events":events,"denials":negative,
        "gateway_image":gateway.IMAGE,"go_controller":"source-owned standard-library candidate",
        "controller_boundary":"external durable state; gateway policy changes by full restart",
        "limitations":[
            "synthetic issuer/principals, no real delegated human or workset admission",
            "Go state controller experimental, not vendor-native belt lifecycle or chosen production stack",
            "Flock and fsync/rename checked on Linux native public CI only, not host-specific durability guarantees",
            "No custom MCP data plane, real credentials, remote client or policy hot reload",
            "No persistent production host, audit sink, G6 owner choice or live tenant acceptance"]}
    def check(name,good):
        checks.append({"name":name,"pass":bool(good)})
        if not good:raise AssertionError(name)
    home=pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            root=pathlib.Path(tmp)
            os.chdir(root)
            stack.callback(os.chdir,home)
            def ctl(op, *params, expect="OK"):
                cmd=[str(binary),op,"-state",str(root/"saved-belts.json"),*map(str,params)]
                response=subprocess.run(cmd,capture_output=True,text=True,timeout=12)
                if response.stderr.strip():
                    # Error output is allowed only as a known program-level failure,
                    # not a raw exception or any credential-containing material.
                    check("go_cli_stderr_empty",False)
                try:
                    data=json.loads(response.stdout.strip())
                except (ValueError,TypeError):
                    raise AssertionError("GO_CLI_UNSTRUCTURED_OUTPUT")
                if expect=="OK":
                    check("go_cli_"+op+"_succeeded_"+str(len(checks)),
                          response.returncode==0 and data.get("status") in
                          ("OK","INITIALIZED","COMMITTED","DECIDED"))
                elif expect=="DENY":
                    check("go_cli_"+op+"_denied_"+str(len(checks)),
                          response.returncode!=0 and data.get("status")=="DENY")
                return data
            registry={"schema":"g1-go-belt-controller/v1","generation":1,
              "belts":{name:{"version":1,"tools":sorted(members)}
                       for name,members in oracle.BELTS.items()},
              "principals":{
                name:{"selected":belt,"revoked":revoked,
                      "grants":sorted(s+"."+t for s,vals in oracle.GRANTS.get("agent:"+name,{}).items()
                                      for t in vals)}
                for name,belt,revoked in (("alpha","research",False),
                                          ("beta","operations",False),
                                          ("revoked","research",True))}}
            seed=root/"seed.json"
            seed.write_bytes(canonical(registry))
            init=ctl("init","-seed",seed)
            check("go_controller_initialized_generation_1",
                  init["generation"]==1 and len(init["sha256"])==64)
            check("go_controller_state_mode_private",
                  (root/"saved-belts.json").stat().st_mode & 0o777 == 0o600)
            s=ctl("read")["state"]
            check("three_versioned_belts_and_two_active_principals",
                  set(s["belts"])==set(oracle.BELTS) and
                  s["principals"]["alpha"]["selected"]=="research" and
                  s["principals"]["beta"]["selected"]=="operations")
            for name,principal,tool,expected in (
                ("alpha_research","alpha","research.search",True),
                ("alpha_unselected","alpha","dispatch.observe",False),
                ("beta_operations","beta","operations.read",True),
                ("beta_not_alpha","beta","research.search",False),
                ("revoked","revoked","research.search",False),
                ("unknown","unknown","research.search",False)):
                result=ctl("allow","-principal",principal,"-tool",tool)
                check("go_decision_"+name,result["allowed"] is expected)
            gateway.docker("network","create",gateway.NETWORK)
            stack.callback(gateway.docker,"network","rm",gateway.NETWORK,check=False)
            address=gateway.docker("network","inspect","-f",
                     "{{(index .IPAM.Config 0).Gateway}}",
                     gateway.NETWORK,capture=True).stdout.strip()
            ctx=multiprocessing.get_context("fork")
            workers={name:g1.start_worker(ctx,name,address,root,stack) for name in oracle.NAMES}
            ports={name:it[0] for name,it in workers.items()}
            logs={name:it[1] for name,it in workers.items()}
            check("twelve_distinct_live_upstreams",
                  len(workers)==12 and len(set(p.pid for _,_,p in workers.values()))==12 and
                  all(p.is_alive() for _,_,p in workers.values()))
            catalog=[(name,tool) for name,port in ports.items()
                     for tool in g1.direct_catalog(address,port)]
            check("sixty_actual_mcp_tools",len(catalog)==60)
            subprocess.run([sys.executable,str(donor/
                "experiments/mcp-jwt-authz/make_issuer.py")],
                check=True,timeout=15,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
            (root/"jwks.json").chmod(0o644)
            tokens={id:(root/("token-"+id+".txt")).read_text()
                    for id in ("alpha","beta","revoked")}
            stack.callback(gateway.docker,"rm","-f",gateway.CONTAINER,check=False)
            def boot():
                read=ctl("read")["state"]
                selections={k:p["selected"] for k,p in read["principals"].items()
                            if k in ("alpha","beta")}
                config,tools=g1.create_config(address,ports,oracle,selections)
                rules=config.splitlines(keepends=True)
                for id,p in read["principals"].items():
                    if p["revoked"]:
                        rules=[line for line in rules if
                               'jwt.sub == "'+id+'"' not in line]
                config="".join(rules)
                (root/"config.yaml").write_text(config)
                (root/"config.yaml").chmod(0o644)
                gateway.start_gateway(root)
                sessions={}
                for id in ("alpha","beta","revoked"):
                    status,_,session=gateway.initialize(tokens[id])
                    check("native_gateway_"+id+"_JWT_valid_"+str(read["generation"]),
                          status==200 and bool(session))
                    sessions[id]=session
                    code,listed=gateway.discover(tokens[id],session)
                    allowed=sorted(t.replace(".","_",1) for t in tools.get(id,[]))\
                            if not read["principals"][id]["revoked"] else []
                    check("native_selected_catalog_"+id+"_generation_"+str(read["generation"]),
                          code==200 and sorted(x["name"] for x in listed)==allowed)
                return read,sessions,sha(config.encode())
            def call(id,session,tool):
                service,operation=tool.split(".",1)
                return gateway.client.call("tools/call",6000+len(events)+len(negative),
                    tokens[id],session[id],
                    {"name":service+"_"+operation,"arguments":
                     {"nonce":service+":"+operation}})[:2]
            def positive(id,sessions,tool,phase):
                code,body=call(id,sessions,tool)
                check("native_allowed_"+phase+"_"+id+"_"+tool,
                      code==200 and "error" not in body and
                      body.get("result",{}).get("isError") is False)
                value=json.loads(body["result"]["content"][0]["text"])
                events.append({"phase":phase,"principal":id,"tool":tool,
                               "value":value["value"]})
                check("actual_upstream_identity_"+str(len(events)),
                      value["service"]+"."+value["tool"]==tool)
            def refuse(id,sessions,tool,phase):
                before=g1.receipt_counts(logs)
                code,body=call(id,sessions,tool)
                after=g1.receipt_counts(logs)
                blocked=code in (401,403) or (code in (400,404) and body.get("error")) or (
                    code==200 and (body.get("error") or body.get("result",{}).get("isError")))
                negative.append({"phase":phase,"principal":id,"tool":tool,
                                 "status":code,"blocked":bool(blocked),
                                 "zero_effect":after==before})
                check("native_denied_"+phase+"_"+id+"_"+tool,
                      bool(blocked) and after==before)
            state,sessions,config0=boot()
            positive("alpha",sessions,"research.search","initial")
            positive("beta",sessions,"operations.read","initial")
            refuse("alpha",sessions,"dispatch.observe","initial")
            refuse("beta",sessions,"research.search","initial")
            phases.append({"name":"1. saved research / ops","allowed":2,"denied":2,
                           "generation":state["generation"],"config_sha256":config0})
            # Simulate interruption after fsyncing staged content but before
            # atomic rename. Canonical source remains unchanged.
            prior=ctl("read")
            fault=ctl("fault-before-rename","-principal","alpha","-belt","engineering",
                      "-expected",1,expect="DENY")
            check("typed_simulated_precommit_abort",
                  fault["error_code"]=="SIMULATED_PRECOMMIT_ABORT")
            after_fault=ctl("read")
            check("interrupted_writer_never_changes_canonical_state",
                  after_fault["generation"]==1 and
                  after_fault["sha256"]==prior["sha256"])
            orphan=list(root.glob(".beltstage-*"))
            check("interrupted_stage_retained_for_recovery_evidence",len(orphan)==1)
            for x in orphan:x.unlink()
            # Two independent OS processes try exact same CAS generation.
            commands=[[str(binary),"select","-state",str(root/"saved-belts.json"),
                       "-principal","alpha","-belt","engineering","-expected","1"]
                      for _ in range(2)]
            processes=[subprocess.Popen(cmd,stdout=subprocess.PIPE,stderr=subprocess.PIPE,
                                       text=True) for cmd in commands]
            contenders=[]
            for proc in processes:
                stdout,stderr=proc.communicate(timeout=10)
                check("CAS_race_no_raw_stderr",stderr=="")
                contenders.append((proc.returncode,json.loads(stdout.strip())))
            check("single_winner_competing_process_CAS",
                  sum(x[0]==0 and x[1].get("status")=="COMMITTED" for x in contenders)==1 and
                  sum(x[0]!=0 and x[1].get("error_code")=="STALE_GENERATION"
                      for x in contenders)==1)
            state=ctl("read")["state"]
            check("CAS_committed_generation_2",
                  state["generation"]==2 and
                  state["principals"]["alpha"]["selected"]=="engineering")
            invalid=ctl("select","-principal","alpha","-belt","unknown",
                        "-expected",2,expect="DENY")
            check("unknown_belt_fail_closed",invalid["error_code"]=="UNKNOWN_BELT")
            invalid=ctl("select","-principal","alpha","-belt","research",
                        "-expected",1,expect="DENY")
            check("stale_generation_fail_closed",invalid["error_code"]=="STALE_GENERATION")
            gateway.docker("rm","-f",gateway.CONTAINER)
            state,sessions,config1=boot()
            check("go_selection_changed_native_gateway_config",
                  config1!=config0 and state["generation"]==2)
            positive("alpha",sessions,"dispatch.observe","switched")
            positive("beta",sessions,"operations.read","switched")
            refuse("alpha",sessions,"research.search","switched")
            refuse("beta",sessions,"dispatch.observe","switched")
            phases.append({"name":"2. CAS-switched alpha","allowed":2,"denied":2,
                           "generation":state["generation"],"config_sha256":config1})
            ctl("revoke","-principal","beta","-expected",2)
            s=ctl("read")["state"]
            check("native_workcell_go_beta_revoked_generation_3",
                  s["generation"]==3 and s["principals"]["beta"]["revoked"])
            decision=ctl("allow","-principal","beta","-tool","operations.read")
            check("external_go_manager_beta_denies",decision["allowed"] is False)
            gateway.docker("rm","-f",gateway.CONTAINER)
            state,sessions,config2=boot()
            check("go_revocation_produces_distinct_native_config",
                  config2!=config1 and state["generation"]==3)
            positive("alpha",sessions,"dispatch.observe","revoked")
            refuse("beta",sessions,"operations.read","revoked")
            phases.append({"name":"3. revoked beta","allowed":1,"denied":1,
                           "generation":state["generation"],"config_sha256":config2})
            counts=g1.receipt_counts(logs)
            check("five_actual_native_tool_effects",
                  len(events)==5 and sum(counts.values())==5 and
                  counts["research"]==1 and counts["operations"]==2 and
                  counts["dispatch"]==2)
            check("all_five_native_denial_probes_zero_effect",
                  len(negative)==5 and all(x["blocked"] and x["zero_effect"] for x in negative))
            check("three_distinct_policy_generation_hashes",
                  len(set(p["config_sha256"] for p in phases))==3)
            receipt["effects"]=counts
            receipt["state_generation"]=state["generation"]
            receipt["state_sha256"]=ctl("read")["sha256"]
            receipt["artifact_source"]="Go stdlib controller + pinned actual Agentgateway"
            receipt["native_arch"]=os.uname().machine
            receipt["controller_state_bytes"]=(root/"saved-belts.json").stat().st_size
            receipt["concurrent_cas_winners"]=1
            receipt["concurrent_cas_stale"]=1
            receipt["interrupted_precommit_recovered"]=True
            receipt["phases"]=phases
            receipt["pass"]=True
    except Exception as exc:
        receipt["failure_class"]=type(exc).__name__
        if isinstance(exc,AssertionError) and exc.args and type(exc.args[0]) is str:
            receipt["failed_check"]=exc.args[0][:130]
    finally:
        os.chdir(home)
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("G1_GO_CONTROLLER_NATIVE",json.dumps({
            "pass":receipt["pass"],"arch":receipt.get("native_arch"),
            "checks":len(checks),"effects":len(events),
            "denied":len(negative),"generation":receipt.get("state_generation"),
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check")},sort_keys=True),flush=True)
    if not receipt["pass"]:return 1
    with (out/"effects.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("phase","principal","tool","value"))
        writer.writeheader();writer.writerows(events)
    with (out/"denials.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("phase","principal","tool","status",
                                            "blocked","zero_effect"))
        writer.writeheader();writer.writerows(negative)
    (out/"policy-phases.svg").write_text(panel(phases))
    rows="".join("<tr><td>"+html.escape(x["name"])+"</td><td>"+
                 str(x["generation"])+"</td><td>"+str(x["allowed"])+
                 "</td><td>"+str(x["denied"])+
                 "</td><td><code>"+x["config_sha256"][:12]+
                 "</code></td></tr>" for x in phases)
    page=('<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width, initial-scale=1">'
      '<title>Go Tool Belt controller feasibility</title>'
      '<style>body{margin:0;background:#eaf1f5;color:#193e56;font:16px Arial,sans-serif}'
      'main{max-width:1180px;margin:auto;padding:43px 28px}'
      'h1{font-size:35px}.lead{color:#4d6c7f;line-height:1.55}'
      '.stats{display:flex;flex-wrap:wrap;gap:14px;margin:26px 0}'
      '.stat,.card{background:white;border:1px solid #cbdce6;border-radius:12px;padding:22px}'
      '.stat b{display:block;font-size:30px}.stat span{font-size:13px;color:#577688}'
      '.card{margin-top:22px}img{max-width:650px;width:100%}'
      '.scroll{overflow-x:auto}table{border-collapse:collapse;min-width:720px;width:100%}'
      'td,th{text-align:left;padding:13px;border-bottom:1px solid #dfeaf1;font-size:13px}'
      'th{text-transform:uppercase;letter-spacing:1px;font-size:11px}'
      '.note{background:#f7fbfd;border-left:3px solid #7d9bae;padding:18px;line-height:1.55}'
      'a{color:#116e8a}</style><main><p>PUBLIC SYNTHETIC · NATIVE G1 CONTROLLER FEASIBILITY</p>'
      '<h1>Tool Belt G1 — durable Go selection</h1>'
      '<p class="lead">Three versioned saved Tool Belts, independent process-level '
      'generation CAS and interrupted precommit recovery. Native pinned Agentgateway '
      'enforces the compiled synthetic policy after each full restart.</p>'
      '<div class="stats"><div class="stat"><b>3</b><span>Saved belts</span></div>'
      '<div class="stat"><b>1 of 2</b><span>CAS winner</span></div>'
      '<div class="stat"><b>5</b><span>Authorized native effects</span></div>'
      '<div class="stat"><b>0</b><span>Forbidden effects</span></div></div>'
      '<div class="card"><img src="policy-phases.svg" alt="G1 Go controller native phases"></div>'
      '<div class="card"><h2>Policy epoch ledger</h2><div class="scroll"><table>'
      '<thead><tr><th>Epoch</th><th>State generation</th><th>Allowed</th>'
      '<th>Denied</th><th>Policy hash</th></tr></thead><tbody>'
      +rows+'</tbody></table></div></div>'
      '<p class="note"><strong>Boundary:</strong> The Go manager is an isolated '
      'candidate, not the selected production solution. It stores synthetic '
      'principal belt selection outside the gateway. Complete gateway restarts '
      'are necessary for policy changes in this fixture. No real user delegation, '
      'workset authorization, provider tenant or production O&M is implied.</p>'
      '<p><a href="effects.csv">Actual tool effects</a> · '
      '<a href="denials.csv">Denied tool calls</a> · '
      '<a href="receipt.json">Execution provenance</a></p></main></html>')
    (out/"index.html").write_text(page)
    return 0
if __name__=="__main__":
    sys.exit(main())
