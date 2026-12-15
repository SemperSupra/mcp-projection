#!/usr/bin/env python3
"""Public-synthetic G2 signed custom claim authorization against actual Agentgateway.

This tests native JWT/CEL match evaluation with a disposable P-256 issuer.
Generated claims are NOT a real human identity, tenant delegation, native
workset admission, or grant freshness proof. Tokens and signing key stay inside
an ephemeral private runner directory and never enter output artifacts.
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
from urllib.error import HTTPError

PROFILE = {
    "alpha": {"agentId":"agent-alpha", "delegatedHuman":"user-alice",
              "worksetRef":"workset-alpha-001", "principalClass":"delegated-agent",
              "selectedBelt":"research"},
    "beta": {"agentId":"agent-beta", "delegatedHuman":"user-bob",
             "worksetRef":"workset-beta-002", "principalClass":"delegated-agent",
             "selectedBelt":"operations"}
}
TOOLS = {"alpha":"research.search", "beta":"operations.read"}
IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def qualified_call(gateway, token, session, name, request_id):
    service, operation = name.split(".",1)
    return gateway.client.call("tools/call", request_id, token, session, {
        "name": service + "_" + operation,
        "arguments": {"nonce": service + ":" + operation}
    })[:2]

def denied(response):
    status, payload=response
    return (status in (401,403) or
            (status in (400,404) and bool(payload.get("error"))) or
            (status==200 and (bool(payload.get("error")) or
                              payload.get("result",{}).get("isError") is True)))

def value_from(response, name):
    status,payload=response
    if status != 200 or "error" in payload:
        raise AssertionError("AUTHORIZED_NATIVE_MCP_HTTP_FAIL")
    result=payload.get("result",{})
    if result.get("isError") is not False:
        raise AssertionError("AUTHORIZED_NATIVE_TOOL_FAIL")
    value=json.loads(result["content"][0]["text"])
    svc,op=name.split(".",1)
    expected=1+int(sha((svc+":"+op).encode())[:8],16)%97
    if value != {"service":svc,"tool":op,"value":expected}:
        raise AssertionError("AUTHORIZED_MCP_WRONG_RESULT")
    return value

def decorate_config(config):
    for principal, profile in PROFILE.items():
        anchor=f'jwt.sub == "{principal}"'
        required="".join(
            f' && has(jwt.{field}) && jwt.{field} == "{value}"'
            for field,value in profile.items())
        if anchor not in config:
            raise AssertionError("MISSING_CEL_PRINCIPAL_ANCHOR")
        config=config.replace(anchor,anchor+required)
    return config

def render_svg(summary):
    entries=[
        ("Authorized native MCP calls",summary["allowed"],"#247d96"),
        ("Valid-signed but unauthorized",summary["signed_denied"],"#527c94"),
        ("Invalid-token authentication denials",summary["auth_denied"],"#697d8b"),
        ("Forbidden upstream effects",summary["forbidden_effects"],"#c34e51")
    ]
    peak=max(1,max(v for _,v,_ in entries))
    bars=[]
    for i,(label,v,color) in enumerate(entries):
        y=105+i*72
        width=round(402*v/peak)
        bars.extend([
            f'<text x="24" y="{y}" fill="#193d54" font-size="16" '
            f'font-family="Arial,sans-serif">{html.escape(label)}</text>',
            f'<rect x="24" y="{y+12}" width="402" height="24" rx="6" fill="#dbeaf2"/>',
            f'<rect x="24" y="{y+12}" width="{width}" height="24" rx="6" fill="{color}"/>',
            f'<text x="445" y="{y+29}" fill="#193d54" font-size="16" '
            f'font-weight="bold" font-family="Arial,sans-serif">{v}</text>'
        ])
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="650" height="448" '
            'viewBox="0 0 650 448" role="img" aria-label="Synthetic JWT claim tuple results">'
            '<rect x="0" y="0" width="650" height="448" rx="14" fill="#f3f7fa"/>'
            '<text x="24" y="45" fill="#193d54" font-family="Arial,sans-serif" '
            'font-size="25" font-weight="bold">G2 signed claim tuple · native gateway</text>'
            + "".join(bars) +
            '<text x="24" y="419" fill="#567284" font-size="13" '
            'font-family="Arial,sans-serif">Disposable issuer and generated worksets only.</text></svg>')

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--donor",type=pathlib.Path,required=True)
    parser.add_argument("--g1",type=pathlib.Path,required=True)
    parser.add_argument("--oracle",type=pathlib.Path,required=True)
    parser.add_argument("--out",type=pathlib.Path,required=True)
    args=parser.parse_args()
    donor=args.donor.resolve()
    g1_root=args.g1.resolve()
    oracle_root=args.oracle.resolve()
    out=args.out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    sys.path.insert(0,str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0,str(oracle_root/"experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec=importlib.util.spec_from_file_location(
        "pin_g1",g1_root/"experiments/g1-twelve-upstream/run.py")
    g1=importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g1)
    gateway.NETWORK="g2-native-claim-tuple-net"
    gateway.CONTAINER="g2-native-claim-tuple"
    checks,observed=[],[]
    receipt={
        "schema":"public-g2-native-signed-workset-claims/v1",
        "gateway_image":gateway.IMAGE,
        "checks":checks,"observations":observed,"pass":False,
        "native_custom_claim_names":list(PROFILE["alpha"]),
        "limitations":[
            "synthetic issuer/key, no real IdP-attested user or delegated-human identity",
            "synthetic signed JWT workset is not protected native workset admission",
            "policy evaluates static issued claims; no native real-time grant lookup or revocation",
            "no production auth provider, persistent target, tenant client or release"
        ]
    }
    def check(name,good):
        checks.append({"name":name,"pass":bool(good)})
        if not good:
            raise AssertionError(name)
    old_cwd=pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root=pathlib.Path(tmp)
            os.chmod(root,0o700)
            os.chdir(root)
            stack.callback(os.chdir,old_cwd)
            gateway.docker("network","create",gateway.NETWORK)
            stack.callback(gateway.docker,"network","rm",gateway.NETWORK,check=False)
            address=gateway.docker("network","inspect","-f",
                                    "{{(index .IPAM.Config 0).Gateway}}",
                                    gateway.NETWORK,capture=True).stdout.strip()
            ctx=multiprocessing.get_context("fork")
            workers={name:g1.start_worker(ctx,name,address,root,stack)
                     for name in oracle.NAMES}
            ports={name:row[0] for name,row in workers.items()}
            logs={name:row[1] for name,row in workers.items()}
            check("twelve_live_independent_upstreams",len(workers)==12 and
                  len(set(w[2].pid for w in workers.values()))==12 and
                  all(w[2].is_alive() for w in workers.values()))
            check("sixty_actual_mcp_tools",
                  sum(len(g1.direct_catalog(address,port))
                      for port in ports.values())==60)
            config,allowed=g1.create_config(address,ports,oracle,
                            {"alpha":"research","beta":"operations"})
            config=decorate_config(config)
            check("native_config_requires_5_claims_per_identity",
                  all(config.count(f'has(jwt.{field})')>=2
                      for field in PROFILE["alpha"]))
            (root/"config.yaml").write_text(config)
            (root/"config.yaml").chmod(0o644)
            subprocess.run([sys.executable,str(donor/
                            "experiments/mcp-jwt-authz/make_issuer.py")],
                           check=True,timeout=15,stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            (root/"jwks.json").chmod(0o644)
            issuer_spec=importlib.util.spec_from_file_location(
                "synthetic_issuer",donor/"experiments/mcp-jwt-authz/make_issuer.py")
            issuer=importlib.util.module_from_spec(issuer_spec)
            issuer_spec.loader.exec_module(issuer)
            now=int(time.time())
            base={"iss":"https://issuer.invalid/m1","aud":"m1-synthetic-client",
                  "iat":now,"exp":now+480}
            def signed(principal, changes=None, remove=()):
                claims={**base,"sub":principal,**PROFILE.get(principal,{})}
                for key in remove:
                    claims.pop(key,None)
                if changes:
                    claims.update(changes)
                return issuer.sign(claims)
            good={p:signed(p) for p in PROFILE}
            stack.callback(gateway.docker,"rm","-f",gateway.CONTAINER,check=False)
            gateway.start_gateway(root)
            expected={p:sorted(t.replace(".","_",1) for t in allowed[p])
                      for p in PROFILE}
            sessions={}
            for principal,token in good.items():
                status,_,session=gateway.initialize(token)
                check("native_positive_init_"+principal,status==200 and bool(session))
                sessions[principal]=session
                status,tools=gateway.discover(token,session)
                check("native_catalog_exact_claim_tuple_"+principal,
                      status==200 and
                      sorted(t["name"] for t in tools)==expected[principal])
            effects_before=g1.receipt_counts(logs)
            for principal in ("alpha","beta"):
                for i in range(3):
                    name=TOOLS[principal]
                    value=value_from(qualified_call(gateway,good[principal],
                                    sessions[principal],name,100+i),name)
                    observed.append({"type":"allow","case":principal+"_signed_all_claims",
                                     "http_status":200,"tool":name,
                                     "upstream_value":value["value"]})
            effects_after=g1.receipt_counts(logs)
            check("six_real_native_authorized_effects",
                  effects_after["research"]-effects_before["research"]==3 and
                  effects_after["operations"]-effects_before["operations"]==3 and
                  sum(effects_after.values())-sum(effects_before.values())==6)
            # All the following have a valid ES256 signature under the same test
            # issuer, and share the permitted subject unless explicitly varied.
            variants=[
                ("alpha_same_sub_machine",signed("alpha",{"principalClass":"machine"}),"alpha","signed"),
                ("alpha_missing_human",signed("alpha",remove=("delegatedHuman",)),"alpha","signed"),
                ("alpha_wrong_human",signed("alpha",{"delegatedHuman":"user-bob"}),"alpha","signed"),
                ("alpha_wrong_agent",signed("alpha",{"agentId":"agent-beta"}),"alpha","signed"),
                ("alpha_wrong_workset",signed("alpha",{"worksetRef":"workset-beta-002"}),"alpha","signed"),
                ("alpha_missing_workset",signed("alpha",remove=("worksetRef",)),"alpha","signed"),
                ("alpha_wrong_belt",signed("alpha",{"selectedBelt":"engineering"}),"alpha","signed"),
                ("alpha_wrong_class",signed("alpha",{"principalClass":"service-account"}),"alpha","signed"),
                ("alpha_nested_workset",signed("alpha",{"worksetRef":["workset-alpha-001"]}),"alpha","signed"),
                ("alpha_injected_workset",signed("alpha",{"worksetRef":"workset-alpha-001\\n|| true"}),"alpha","signed"),
                ("beta_machine_same_subject",signed("beta",{"principalClass":"machine"}),"beta","signed"),
                ("beta_foreign_workset",signed("beta",{"worksetRef":"workset-alpha-001"}),"beta","signed"),
                ("beta_wrong_human",signed("beta",{"delegatedHuman":"user-alice"}),"beta","signed"),
                ("beta_missing_agent",signed("beta",remove=("agentId",)),"beta","signed"),
            ]
            neg_count=0
            for name,token,principal,kind in variants:
                before=g1.receipt_counts(logs)
                status,_,session=gateway.initialize(token)
                check(name+"_signed_token_valid",status==200 and bool(session))
                code,listed=gateway.discover(token,session)
                check(name+"_catalog_filtered",code==200 and listed==[])
                response=qualified_call(gateway,token,session,TOOLS[principal],500+neg_count)
                after=g1.receipt_counts(logs)
                check(name+"_no_upstream_effect",denied(response) and before==after)
                observed.append({"type":"signed-deny","case":name,"http_status":response[0],
                                 "tool":TOOLS[principal],"upstream_value":None})
                neg_count+=1
            # Valid signatures and correct subject, but not a target on the selected belt.
            for principal in ("alpha","beta"):
                other=TOOLS["beta" if principal=="alpha" else "alpha"]
                before=g1.receipt_counts(logs)
                resp=qualified_call(gateway,good[principal],sessions[principal],
                                    other,700+neg_count)
                after=g1.receipt_counts(logs)
                check("cross_belt_"+principal+"_no_effect",denied(resp) and before==after)
                observed.append({"type":"signed-deny",
                    "case":principal+"_correct_claims_foreign_tool",
                    "http_status":resp[0],"tool":other,"upstream_value":None})
                neg_count+=1
            # Invalid-issuer/expired/bad audience/forged tokens must fail
            # initialization before a native tool can be invoked.
            bad_tokens=[
                ("wrong_audience",signed("alpha",{"aud":"another-client"})),
                ("wrong_issuer",signed("alpha",{"iss":"https://other.invalid"})),
                ("expired",signed("alpha",{"iat":now-1300,"exp":now-600})),
            ]
            forged=good["alpha"].rsplit(".",1)
            signature=forged[-1]
            bad_tokens.append(("forged_signature",forged[0]+"."+("A" if signature[0]!="A" else "B")+signature[1:]))
            for name,token in bad_tokens:
                before=g1.receipt_counts(logs)
                status,_,session=gateway.initialize(token)
                after=g1.receipt_counts(logs)
                check("native_authn_denies_"+name,status in (401,403) and before==after)
                observed.append({"type":"authn-deny","case":name,
                                 "http_status":status,"tool":"research.search",
                                 "upstream_value":None})
            final=g1.receipt_counts(logs)
            check("exact_six_effects_all_other_services_zero",
                  sum(final.values())==6 and final["research"]==3 and
                  final["operations"]==3 and
                  all(value==0 for s,value in final.items()
                      if s not in ("research","operations")))
            check("generated_valid_signed_misbindings_no_effect",
                  sum(x["type"]=="signed-deny" for x in observed)==16)
            check("generated_invalid_token_denials_no_effect",
                  sum(x["type"]=="authn-deny" for x in observed)==4)
            receipt["effects"]=final
            receipt["allowed_native_effects"]=6
            receipt["signed_denied"]=16
            receipt["authentication_denied"]=4
            receipt["forbidden_upstream_effects"]=0
            receipt["native_config_sha256"]=sha(config.encode())
            receipt["native_config_bytes"]=len(config.encode())
            receipt["architecture"]=os.uname().machine
            receipt["native_policy"]="pinned Agentgateway JWT/CEL with five generated claims"
            receipt["pass"]=True
    except Exception as e:
        receipt["failure_class"]=type(e).__name__
        if isinstance(e,AssertionError) and e.args and isinstance(e.args[0],str):
            receipt["failed_check"]=e.args[0][:130]
    finally:
        os.chdir(old_cwd)
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("G2_SIGNED_CLAIMS_RESULT",json.dumps({
            "pass":receipt["pass"],"arch":receipt.get("architecture"),
            "checks":len(checks),"allowed":receipt.get("allowed_native_effects"),
            "signed_denied":receipt.get("signed_denied"),
            "authn_denied":receipt.get("authentication_denied"),
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check")},sort_keys=True),flush=True)
    if not receipt["pass"]:
        return 1
    with (out/"cases.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("type","case","http_status","tool","upstream_value"))
        writer.writeheader()
        writer.writerows(observed)
    summary={"allowed":6,"signed_denied":16,"auth_denied":4,
             "forbidden_effects":0,
             "native_config_sha256":receipt["native_config_sha256"],
             "evidence_limitations":receipt["limitations"]}
    (out/"summary.json").write_text(json.dumps(summary,indent=2,sort_keys=True)+"\n")
    (out/"claim-tuple.svg").write_text(render_svg(summary))
    rows=[]
    for group in ("allow","signed-deny","authn-deny"):
        count=sum(x["type"]==group for x in observed)
        rows.append(f'<tr><td>{group}</td><td>{count}</td><td>{"0" if group!="allow" else "6"}</td></tr>')
    page=(
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Native G2 signed claim tuple qualification</title>'
      '<style>body{margin:0;background:#eaf1f5;color:#193d54;font:16px Arial,sans-serif}'
      'main{max-width:1180px;padding:45px 28px;margin:auto}'
      'h1{font-size:35px;margin:6px 0 15px}.lead{line-height:1.55;color:#486779}'
      '.stats{display:flex;flex-wrap:wrap;gap:14px;margin:25px 0}'
      '.stat{padding:18px 22px;background:#fff;border:1px solid #cbdce6;border-radius:12px}'
      '.stat strong{font-size:30px;display:block}.stat span{font-size:12px;color:#527286}'
      '.card{background:white;border:1px solid #cbdce6;border-radius:12px;padding:26px;margin:20px 0}'
      'img{max-width:650px;width:100%}td,th{padding:14px;border-bottom:1px solid #e1e9ef;text-align:left}'
      'table{border-collapse:collapse;min-width:450px}a{color:#196e8d}'
      '.note{background:#f9fbfc;border-left:3px solid #587b8c;padding:18px;line-height:1.6}'
      '</style><main><p>PUBLIC SYNTHETIC · NATIVE JWT/CEL</p>'
      '<h1>Tool Belt G2 — signed identity tuple</h1>'
      '<p class="lead">Six actual native MCP calls from two separate generated principals. '
      'Custom signed agent identity, delegated human, workset, principal class, and selected '
      'belt must all match the native CEL rule before a tool can be seen or invoked.</p>'
      '<section class="stats"><div class="stat"><strong>6</strong><span>Allowed native effects</span></div>'
      '<div class="stat"><strong>16</strong><span>Valid signed-but-denied attempts</span></div>'
      '<div class="stat"><strong>4</strong><span>Rejected JWT authentication</span></div>'
      '<div class="stat"><strong>0</strong><span>Forbidden upstream effects</span></div></section>'
      '<section class="card"><img src="claim-tuple.svg" alt="G2 native JWT claim tuple results"></section>'
      '<section class="card"><h2>Decision summary</h2><table><thead>'
      '<tr><th>Class</th><th>Attempts</th><th>Upstream effects</th></tr></thead><tbody>'
      +''.join(rows)+'</tbody></table></section>'
      '<p class="note"><strong>Boundary:</strong> The JWT signatures, bearer tokens, claims and '
      'P-256 signing key are ephemeral generated fixtures, not a real human or machine identity. '
      'The native gateway evaluates the five claims plus tool name and target; no live native '
      'protected workset grant, dynamic revocation, provider entitlement or production service '
      'was exercised. No token bytes or signing key are included in these reports.</p>'
      '<p><a href="cases.csv">Machine-readable cases</a> · '
      '<a href="summary.json">Summary</a> · '
      '<a href="receipt.json">Native evidence</a></p></main></html>'
    )
    (out/"index.html").write_text(page)
    return 0

if __name__=="__main__":
    sys.exit(main())
