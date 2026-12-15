#!/usr/bin/env python3
"""Public-synthetic independent *compiled binary* CLI Unicode-key boundary.

Reproduces Paco's C15 U+017F semantic alias negative cases against the exact
C43 successor code compiled with the pinned Go 1.23.2 native toolchain.
No secrets, production state, private source, user identities, or network.
"""
import argparse
import hashlib
import json
import pathlib
import subprocess
import sys
import tempfile

SCHEMA="toolbelt-c43-native-go-1.23.2-unicode-cli/v1"

def canon(o):
    return json.dumps(o,sort_keys=True,ensure_ascii=False,separators=(",",":")).encode()

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--binary",required=True,type=pathlib.Path)
    parser.add_argument("--out",required=True,type=pathlib.Path)
    parser.add_argument("--arch",required=True,choices=["x64","arm64"])
    a=parser.parse_args()
    binary=a.binary.resolve()
    out=a.out.resolve()
    out.mkdir(parents=True,exist_ok=True)
    seed={"schema":"g1-go-belt-controller/v1","generation":1,
          "belts":{"research":{"version":1,"tools":["research.search"]},
                   "engineering":{"version":1,"tools":["github.read"]},
                   "operations":{"version":1,"tools":["operations.read"]}},
          "principals":{"alpha":{"selected":"research","revoked":False,
                                 "grants":["research.search"]},
                        "beta":{"selected":"operations","revoked":False,
                                "grants":["operations.read"]}}}
    pristine=canon(seed)
    raw=pristine.decode()
    alpha='"selected":"research"'
    schema='"schema":"g1-go-belt-controller/v1"'
    assert raw.count(alpha)==1 and raw.count(schema)==1
    def changed(needle,replacement):
        assert raw.count(needle)==1
        return raw.replace(needle,replacement,1).encode()
    tests=[
       ("literal-long-s-schema",changed(schema,'"ſchema":"g1-go-belt-controller/v1"')),
       ("escaped-long-s-schema",changed(schema,r'"\u017Fchema":"g1-go-belt-controller/v1"')),
       ("literal-long-s-selected",changed(alpha,'"ſelected":"operations"')),
       ("escaped-long-s-selected",changed(alpha,r'"\u017Felected":"operations"')),
       ("duplicate-selected-then-long-s",changed(alpha,alpha+',"ſelected":"operations"')),
       ("duplicate-long-s-then-selected",changed(alpha,'"ſelected":"operations",'+alpha)),
       ("escaped-long-s-duplicate",changed(alpha,alpha+r',"\u017Felected":"operations"')),
       ("nonascii-principal-name",changed('"alpha":','"Klpha":'))
    ]
    receipt={"schema":SCHEMA,"arch":a.arch,"pass":False,
             "test_count":len(tests),"checks":[],"binary_source":"C43 successor",
             "positive":{"valid_read":False,"allowed_alpha":False,"denied_alpha_wrong_belt":False},
             "unknowns":["not a live gateway client attestation","not deployment authorization",
                         "no real workset, principal identity or production acceptance"]}
    def run(binary,path,cmd,**kwargs):
        result=subprocess.run([str(binary),cmd,"-state",str(path)]+
                     [v for k,value in kwargs.items() for v in ("-"+k,str(value))],
                     capture_output=True,text=True,timeout=8)
        try:
            value=json.loads(result.stdout)
        except (ValueError,TypeError):
            value={}
        return {"exit":result.returncode,"stdout":value,
                "stderr_empty":result.stderr==""}
    def check(name,pred):
        receipt["checks"].append({"name":name,"pass":bool(pred)})
        if not pred:raise AssertionError(name)
    try:
        with tempfile.TemporaryDirectory(prefix="tb-c43-cli-") as dirname:
            home=pathlib.Path(dirname)
            state_dir=home/"owned"
            state_dir.mkdir(mode=0o700)
            state=state_dir/"belts.json"
            state.write_bytes(pristine)
            state.chmod(0o600)
            valid=run(binary,state,"read")
            check("native_cli_valid_canonical_read",
                  valid["exit"]==0 and valid["stderr_empty"] and
                  valid["stdout"].get("status") in ("OK","READ","DECIDED"))
            allowed=run(binary,state,"allow",principal="alpha",tool="research.search")
            check("native_cli_positive_principal_selected_belt",
                  allowed["exit"]==0 and allowed["stdout"].get("allowed") is True
                  and allowed["stderr_empty"])
            denied=run(binary,state,"allow",principal="alpha",tool="operations.read")
            check("native_cli_wrong_belt_returns_false",
                  denied["exit"]==0 and denied["stdout"].get("allowed") is False
                  and denied["stderr_empty"])
            receipt["positive"]={"valid_read":True,"allowed_alpha":True,
                                 "denied_alpha_wrong_belt":True}
            for label,payload in tests:
                state.write_bytes(payload)
                state.chmod(0o600)
                before=hashlib.sha256(state.read_bytes()).hexdigest()
                for cmd in ("read","allow"):
                    outcome=run(binary,state,cmd,**(
                        {"principal":"alpha","tool":"operations.read"} if cmd=="allow" else {}))
                    check(label+"_"+cmd+"_structured_noncanonical_denial",
                          outcome["exit"]==3 and outcome["stderr_empty"] and
                          outcome["stdout"].get("status")=="DENY" and
                          outcome["stdout"].get("error_code")=="NONCANONICAL_STATE_KEY" and
                          "state" not in outcome["stdout"] and
                          "allowed" not in outcome["stdout"])
                check(label+"_no_persisted_change",
                      hashlib.sha256(state.read_bytes()).hexdigest()==before)
            receipt["pass"]=True
    except Exception as exc:
        receipt["failure_class"]=type(exc).__name__
        receipt["failed_check"]=str(exc)[:120] if isinstance(exc,AssertionError) else "cli_exception"
    finally:
        receipt["checks_passed"]=sum(x["pass"] for x in receipt["checks"])
        receipt["checks_total"]=len(receipt["checks"])
        (out/"unicode-cli-receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("C43_INDEPENDENT_NATIVE_BINARY_UNICODE",json.dumps({
            "arch":a.arch,"pass":receipt["pass"],"checks":receipt["checks_total"],
            "passed":receipt["checks_passed"],
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check")},sort_keys=True),flush=True)
    return 0 if receipt["pass"] else 1

if __name__=="__main__":
    sys.exit(main())
