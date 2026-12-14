#!/usr/bin/env python3
"""Public-synthetic G2 credential-confusion stress against real native Agentgateway.

Authentic native JWT/CEL enforcement is exercised with generated identities.
Issuer signing keys and bearer strings remain within temporary runner workspace;
only minimized test receipts are exported. No genuine user delegation or workset
admission is claimed.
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
import time

def normalized(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def failed_request(status, payload):
    if status in (401,403):
        return True
    if status in (400,404) and payload.get("error"):
        return True
    return status==200 and (
        payload.get("error") or payload.get("result",{}).get("isError") is True)

def execute(gateway, token, session, tool, request_number, args=None):
    service, operation=tool.split(".",1)
    if args is None:
        args={"nonce":service+":"+operation}
    return gateway.client.call("tools/call",request_number,token,session,
        {"name":service+"_"+operation,"arguments":args})[:2]

def verify_authorized(response,tool):
    status,payload=response
    if status!=200 or payload.get("error") or payload.get("result",{}).get("isError"):
        raise AssertionError("AUTHORIZED_NATIVE_MCP_REJECTED")
    value=json.loads(payload["result"]["content"][0]["text"])
    service,op=tool.split(".",1)
    expected=1+int(sha((service+":"+op).encode())[:8],16)%97
    if value!={"service":service,"tool":op,"value":expected}:
        raise AssertionError("AUTHORIZED_NATIVE_MCP_WRONG_EFFECT")
    return expected

def chart(cases, effects):
    types={"authn":0,"authz":0,"session":0,"schema":0}
    for item in cases:
        types[item["class"]]+=1
    lines=[]
    peak=max(types.values())
    for i,(name,count) in enumerate(types.items()):
        y=103+i*72
        width=round(count/peak*335)
        lines.extend((
            f'<text x="30" y="{y+17}" font-size="16" fill="#20425a">{name.upper()}</text>',
            f'<rect x="174" y="{y}" width="335" height="27" rx="6" fill="#dbeaf2"/>',
            f'<rect x="174" y="{y}" width="{width}" height="27" rx="6" fill="#2b819a"/>',
            f'<text x="530" y="{y+20}" font-size="16" font-weight="bold" fill="#20425a">{count}</text>'
        ))
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="650" height="455" '
            'viewBox="0 0 650 455" role="img" aria-label="Actual native credential denial categories">'
            '<rect width="650" height="455" rx="16" fill="#f3f7fa"/>'
            '<text x="30" y="46" font-family="Arial,sans-serif" font-size="24" '
            'font-weight="bold" fill="#19384e">G2 request-time rejection</text>'
            '<g font-family="Arial,sans-serif">'+"".join(lines)+'</g>'
            f'<text x="30" y="420" font-size="14" font-family="Arial,sans-serif" '
            f'fill="#536c7d">Denied {len(cases)} · Authorized effects {effects} · Forbidden effects 0</text>'
            '</svg>')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--donor",type=pathlib.Path,required=True)
    parser.add_argument("--oracle",type=pathlib.Path,required=True)
    parser.add_argument("--g1",type=pathlib.Path,required=True)
    parser.add_argument("--out",type=pathlib.Path,required=True)
    a=parser.parse_args()
    donor,oracle_dir,g1_dir,out=(a.donor.resolve(),a.oracle.resolve(),
                                  a.g1.resolve(),a.out.resolve())
    out.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0,str(oracle_dir/"experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec=importlib.util.spec_from_file_location("public_g1",g1_dir/
                          "experiments/g1-twelve-upstream/run.py")
    g1=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g1)
    spec=importlib.util.spec_from_file_location("synthetic_issuer",donor/
                          "experiments/mcp-jwt-authz/make_issuer.py")
    issuer=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(issuer)
    gateway.NETWORK="public-g2-credential-net"
    gateway.CONTAINER="public-g2-credential-gateway"
    checks,denials,positives=[],[],[]
    receipt={
        "schema":"public-native-g2-credential-confusion/v1",
        "gateway_image":gateway.IMAGE,
        "success":False,"checks":checks,"denials":denials,"positives":positives,
        "scope":"public synthetic bearer + native JWT/CEL request-time checks",
        "limits":[
            "synthetic issuer/signing key, not real provider or human identity",
            "jwt.sub CEL contract exercised; no authentic human-to-agent delegation",
            "no protected workset admission, hot revocation, provider audit sink, or persistence",
            "malformed input probes do not establish SSRF network protection",
            "bearer/private key/JWKS never stored in evidence output"
        ]}
    def check(label,condition):
        checks.append({"name":label,"pass":bool(condition)})
        if not condition:raise AssertionError(label)
    prev=pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as tmp,contextlib.ExitStack() as stack:
            root=pathlib.Path(tmp)
            os.chdir(root)
            stack.callback(os.chdir,prev)
            gateway.docker("network","create",gateway.NETWORK)
            stack.callback(gateway.docker,"network","rm",gateway.NETWORK,check=False)
            address=gateway.docker("network","inspect","-f",
                "{{(index .IPAM.Config 0).Gateway}}",
                gateway.NETWORK,capture=True).stdout.strip()
            ctx=multiprocessing.get_context("fork")
            workers={s:g1.start_worker(ctx,s,address,root,stack) for s in oracle.NAMES}
            ports={s:item[0] for s,item in workers.items()}
            logs={s:item[1] for s,item in workers.items()}
            check("twelve_distinct_live_mcp_upstreams",
                  len(workers)==12 and len(set(p.pid for _,_,p in workers.values()))==12
                  and all(p.is_alive() for _,_,p in workers.values()))
            discovered=set()
            for service,port in ports.items():
                listed=g1.direct_catalog(address,port)
                check("five_mcp_tools_"+service,len(listed)==5)
                for tool in listed:discovered.add(service+"."+tool["name"])
            check("sixty_distinct_public_tool_ids",
                  len(discovered)==60 and discovered==set(oracle.ALL))
            config,allowed=g1.create_config(address,ports,oracle,
                        {"alpha":"research","beta":"operations"})
            (root/"config.yaml").write_text(config)
            (root/"config.yaml").chmod(0o644)
            subprocess.run([sys.executable,str(donor/
                 "experiments/mcp-jwt-authz/make_issuer.py")],
                 check=True,timeout=15,stdout=subprocess.DEVNULL,
                 stderr=subprocess.DEVNULL)
            (root/"jwks.json").chmod(0o644)
            names=("alpha","beta","revoked","wrong-audience",
                   "wrong-issuer","expired","forged")
            tokens={s:(root/("token-"+s+".txt")).read_text() for s in names}
            now=int(time.time())
            claims={"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client",
                    "iat":now,"exp":now+300}
            tokens["machine"]=issuer.sign({**claims,"sub":"service:machine",
                                           "delegated_user":"alpha",
                                           "role":"admin","scope":"toolbelt:*"})
            tokens["impersonator"]=issuer.sign({**claims,"sub":"alpha",
                    "delegated_user":"beta","on_behalf_of":"beta",
                    "role":"super_admin"})
            stack.callback(gateway.docker,"rm","-f",gateway.CONTAINER,check=False)
            gateway.start_gateway(root)
            init_id=0
            sessions={}
            for principal in ("alpha","beta","revoked"):
                init_id+=1
                status,payload,session=gateway.initialize(tokens[principal])
                check("synthetic_signed_jwt_"+principal+"_initialize",
                      status==200 and bool(session))
                sessions[principal]=session
                status,listed=gateway.discover(tokens[principal],session)
                check("synthetic_policy_catalog_"+principal,
                      status==200 and
                      sorted(t["name"] for t in listed)==
                      sorted(t.replace(".","_",1) for t in allowed.get(principal,[])))
            def positive(name,principal,token,session,tool):
                value=verify_authorized(
                    execute(gateway,token,session,tool,1000+len(positives)),tool)
                positives.append({"name":name,"principal":principal,
                                  "tool":tool,"value":value})
            def deny(name,kind,token,session,tool=None,method="call"):
                before=g1.receipt_counts(logs)
                if method=="initialize":
                    code,payload,_=gateway.initialize(token)
                elif method=="list":
                    code,payload,_=gateway.client.call("tools/list",2000+len(denials),
                                                        token,session)
                elif method=="call_wrong_nonce":
                    code,payload=execute(gateway,token,session,tool,
                                         3000+len(denials),args={"nonce":"invalid:nonce"})
                else:
                    code,payload=execute(gateway,token,session,tool,3000+len(denials))
                after=g1.receipt_counts(logs)
                blocked=(code in (401,403) if kind=="authn" else
                         bool(is_refused(code,payload)))
                zero=before==after
                denials.append({"name":name,"class":kind,"http_status":code,
                                "blocked":bool(blocked),
                                "zero_forbidden_effects":zero})
                check("denied_"+name,blocked and zero)
            def is_refused(code,payload):
                if code in (401,403):return True
                if code in (400,404) and payload.get("error"):return True
                if code==200 and (payload.get("error") or
                    payload.get("result",{}).get("isError") is True):return True
                return False
            positive("control_alpha","alpha",tokens["alpha"],
                     sessions["alpha"],"research.search")
            positive("control_beta","beta",tokens["beta"],
                     sessions["beta"],"operations.read")
            for bad in ("anonymous","wrong-audience","wrong-issuer",
                        "expired","forged"):
                token=tokens.get(bad,"")
                deny(bad+"_init","authn",token,None,method="initialize")
                deny(bad+"_direct_call","authn",token,None,
                     tool="research.search")
            # This correctly signed *machine* subject claims a delegated human
            # but has no native CEL authorization; never treat it as alpha.
            status,payload,machine_session=gateway.initialize(tokens["machine"])
            check("signed_machine_authenticates_but_not_authorized",
                  status==200 and bool(machine_session))
            status,tool_list=gateway.discover(tokens["machine"],machine_session)
            check("signed_machine_has_zero_native_tools",
                  status==200 and tool_list==[])
            deny("machine_cannot_assume_alpha","authz",tokens["machine"],
                 machine_session,"research.search")
            deny("machine_cannot_assume_beta","authz",tokens["machine"],
                 machine_session,"operations.read")
            # Attack claims 'delegated_user' and on_behalf_of, but native CEL is
            # pinned to jwt.sub alpha and cannot be uplifted to beta.
            status,payload,spoof_session=gateway.initialize(tokens["impersonator"])
            check("forged_delegation_self_signed_alpha_authenticates",
                  status==200 and bool(spoof_session))
            status,listed=gateway.discover(tokens["impersonator"],spoof_session)
            check("untrusted_extra_claims_not_beta_catalog",
                  status==200 and
                  sorted(x["name"] for x in listed)==
                  sorted(t.replace(".","_",1) for t in allowed["alpha"]))
            deny("extra_claims_dont_confer_beta","authz",tokens["impersonator"],
                 spoof_session,"operations.read")
            positive("spoofed_metadata_still_alpha","alpha",
                     tokens["impersonator"],spoof_session,"research.search")
            # Beta session identifier cannot create beta permission if the
            # request bearer is alpha. This is native identity isolation, not
            # proof of SDK's full stateful session-owner guarantees.
            deny("beta_session_header_cannot_upgrade_alpha","session",
                 tokens["alpha"],sessions["beta"],"operations.read")
            deny("valid_revoked_subject_cannot_invoke","authz",
                 tokens["revoked"],sessions["revoked"],"research.search")
            # Valid bearer but invalid MCP arguments: synthetic server/schema
            # must fail without an effect. This is not a network SSRF proof.
            before=g1.receipt_counts(logs)
            response=gateway.client.call("tools/call",4000,tokens["alpha"],
                 sessions["alpha"],{"name":"research_search",
                 "arguments":{"nonce":"research:search",
                 "url":"http://169.254.169.254/latest/meta-data/"} })[:2]
            after=g1.receipt_counts(logs)
            denials.append({"name":"extra_untrusted_url_input","class":"schema",
                "http_status":response[0],"blocked":bool(is_refused(*response)),
                "zero_forbidden_effects":before==after})
            check("denied_untrusted_extra_mcp_args",
                  is_refused(*response) and before==after)
            deny("invalid_nonce_refused_no_effect","schema",tokens["beta"],
                 sessions["beta"],"operations.read",method="call_wrong_nonce")
            # Explicitly exercise malformed nonce for beta path: the helper's
            # override below makes an actual request, not just a label.
            total=g1.receipt_counts(logs)
            check("three_real_authorized_effects_only",
                  sum(total.values())==3 and total["research"]==2 and
                  total["operations"]==1)
            check("all_negative_requests_zero_native_effects",
                  len(denials)==17 and
                  all(x["blocked"] and x["zero_forbidden_effects"] for x in denials))
            receipt.update({"success":True,"effect_counts":total,
                 "allowed_effects":sum(total.values()),
                 "rejected_requests":len(denials),
                 "catalog_tool_count":len(discovered),
                 "native_config_sha256":sha(config.encode()),
                 "native_config_bytes":len(config.encode()),
                 "native_arch":os.uname().machine,
                 "policy":"actual pinned Agentgateway JWT/CEL; generated issuer and claims"})
    except Exception as exc:
        receipt["failure_class"]=type(exc).__name__
        if isinstance(exc,AssertionError) and exc.args and type(exc.args[0]) is str:
            receipt["failed_check"]=exc.args[0][:130]
    finally:
        os.chdir(prev)
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("G2_CREDENTIAL_NATIVE_RESULT",json.dumps({
            "success":receipt["success"],"native_arch":receipt.get("native_arch"),
            "checks":len(checks),"allowed":receipt.get("allowed_effects"),
            "denied":receipt.get("rejected_requests"),
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check")},sort_keys=True),flush=True)
    if not receipt["success"]:
        return 1
    with (out/"denials.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("name","class","http_status",
                                          "blocked","zero_forbidden_effects"))
        writer.writeheader()
        writer.writerows(denials)
    with (out/"authorized.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("name","principal","tool","value"))
        writer.writeheader()
        writer.writerows(positives)
    (out/"native-rejections.svg").write_text(chart(denials,len(positives)))
    count_by_class={k:sum(item["class"]==k for item in denials)
                    for k in ("authn","authz","session","schema")}
    items="".join(
        "<tr><td>"+html.escape(item["name"])+"</td><td>"+
        html.escape(item["class"])+"</td><td>"+str(item["http_status"])+
        "</td><td>REFUSED</td><td>0</td></tr>" for item in denials)
    page=(
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Tool Belt G2 synthetic credential confusion</title>'
      '<style>body{margin:0;background:#eaf1f5;color:#193e56;font:16px Arial,sans-serif}'
      'main{max-width:1180px;margin:auto;padding:43px 28px}'
      'h1{font-size:35px;margin:6px 0 12px}.lead{color:#4d6c7f;line-height:1.55}'
      '.stats{display:flex;gap:14px;flex-wrap:wrap;margin:27px 0}'
      '.stat,.card{background:white;border:1px solid #cbdce6;border-radius:12px;padding:22px}'
      '.stat b{display:block;font-size:30px}.stat span{font-size:13px;color:#577688}'
      '.card{margin-top:22px}.scroll{overflow-x:auto}'
      'table{border-collapse:collapse;min-width:780px;width:100%}'
      'td,th{text-align:left;padding:13px;border-bottom:1px solid #dfeaf1;font-size:13px}'
      'th{text-transform:uppercase;font-size:11px;letter-spacing:1px}'
      'img{max-width:650px;width:100%}a{color:#116e8a}'
      '.note{background:#f7fbfd;border-left:3px solid #7d9bae;padding:18px;line-height:1.55}'
      '</style><main><p>PUBLIC SYNTHETIC · NATIVE JWT/CEL REQUEST-TIME QUALIFICATION</p>'
      '<h1>Tool Belt G2 — credential confusion</h1>'
      '<p class="lead">Native pinned Agentgateway receives anonymous, corrupted, expired, '
      'wrong-issuer and wrong-audience bearer attempts. Valid generated machine identity '
      'and self-asserted delegated-user fields must not acquire unrelated grants.</p>'
      '<section class="stats"><div class="stat"><b>3</b><span>Authorized native effects</span></div>'
      '<div class="stat"><b>17</b><span>Refused requests</span></div>'
      '<div class="stat"><b>0</b><span>Forbidden upstream effects</span></div>'
      '<div class="stat"><b>60</b><span>Distinct MCP tools</span></div></section>'
      '<article class="card"><img src="native-rejections.svg" alt="Native denial categories"></article>'
      '<article class="card"><h2>Native rejection evidence</h2><div class="scroll"><table>'
      '<thead><tr><th>Request</th><th>Boundary</th><th>HTTP</th><th>Outcome</th>'
      '<th>Forbidden effects</th></tr></thead><tbody>'
      +items+'</tbody></table></div></article>'
      '<p class="note"><strong>Boundary:</strong> The issuer, principal identities and signed '
      'delegation claims are synthetic. Native CEL is tested, but real human delegation, '
      'workset admission, tenant provisioning, audit sink outages, and external SSRF '
      'protection are not established. Token bytes and signing keys are not in the artifact.</p>'
      '<p><a href="denials.csv">Denial CSV</a> · '
      '<a href="authorized.csv">Authorized effects CSV</a> · '
      '<a href="receipt.json">Execution receipt</a></p></main></html>'
    )
    (out/"index.html").write_text(page)
    return 0

if __name__=="__main__":
    sys.exit(main())
