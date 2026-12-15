#!/usr/bin/env python3
"""Independent public C13 adversarial screen of original, immutable C11 Go CLI.

This deliberately DOES NOT modify, rebuild or extend the original beltctl.
The matrix concerns same-Unix-UID local file/actor trust, not a remote principal
or native Agentgateway security finding.
"""
import argparse
import csv
import hashlib
import html
import json
import os
import pathlib
import stat
import subprocess
import tempfile
from collections import Counter

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def seed_state():
    return {
        "schema": "g1-go-belt-controller/v1", "generation": 1,
        "belts": {
            "research": {"version":1,"tools":["research.search","github.read"]},
            "engineering": {"version":1,"tools":["dispatch.observe","github.read"]},
            "operations": {"version":1,"tools":["operations.read","metrics.read"]}
        },
        "principals": {
            "alpha": {"selected":"research","revoked":False,
                      "grants":["research.search","github.read","dispatch.observe"]},
            "beta": {"selected":"operations","revoked":False,
                     "grants":["operations.read","metrics.read"]},
            "revoked": {"selected":"research","revoked":True,"grants":[]}
        }
    }

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    parser.add_argument("--arch", choices=("x64","arm64"), required=True)
    args = parser.parse_args()
    binary, out = args.binary.resolve(), args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    checks, findings = [], []
    def check(name, condition):
        checks.append({"name":name, "pass":bool(condition)})
        if not condition: raise AssertionError(name)
    def finding(key, description, observed, evidence, impact, boundary):
        findings.append({
            "key":key, "description":description, "observed":bool(observed),
            "classification":impact, "boundary":boundary, "evidence":evidence
        })
        check("reproduce_"+key, observed)
    receipt = {
        "schema":"public-c13-go-controller-trust-boundary/v1",
        "architecture":args.arch,
        "original_binary_sha256":digest(binary.read_bytes()),
        "harness_pass":False, "checks":checks, "findings":findings,
        "security_disposition":"PENDING",
        "limits":[
            "All actors in probes share the same Unix UID: no cross-user privilege claim.",
            "All state and symlink experiments use temporary public-synthetic fixture files.",
            "Accepting symlink aliases is a state-path canonicalization hazard only if caller permits aliases.",
            "No native Agentgateway, real account, protected workset or remote client was accessed.",
            "No production vulnerability severity or exposure asserted; a trusted 0700 directory mitigates several paths."
        ]
    }
    try:
        with tempfile.TemporaryDirectory(prefix="c13-go-trust-") as dirname:
            root = pathlib.Path(dirname)
            os.chmod(root, 0o700)
            binary_env = {"PATH":"/usr/bin:/bin", "HOME":str(root),
                          "LANG":"C", "LC_ALL":"C", "C13_ACTOR":"alpha"}
            def run(command, state, *argv):
                p = subprocess.run(
                    [str(binary), command, "-state", str(state), *map(str,argv)],
                    cwd=root, env=binary_env, capture_output=True,
                    text=True, timeout=12
                )
                check("no_stderr_"+command+"_"+str(len(checks)), not p.stderr)
                return p.returncode, json.loads(p.stdout.strip())
            def fresh(name):
                location = root/name
                location.mkdir(mode=0o700)
                os.chmod(location,0o700)
                seedfile=location/"seed.json"
                seedfile.write_bytes(canonical(seed_state()))
                statefile=location/"state.json"
                code,result = run("init", statefile, "-seed", seedfile)
                check("fresh_init_"+name,
                      code==0 and result["status"]=="INITIALIZED" and
                      result["generation"]==1)
                return location, statefile, result
            # Baseline: built-in OS file protections and normal stale-CAS gates do work.
            safe, safe_state, safe_init = fresh("baseline")
            check("state_file_is_0600",
                  stat.S_IMODE(os.stat(safe_state).st_mode)==0o600)
            code,result=run("allow",safe_state,"-principal","alpha","-tool","research.search")
            check("normal_principal_grant_works",
                  code==0 and result["allowed"] is True)
            code,result=run("allow",safe_state,"-principal","alpha","-tool","operations.read")
            check("foreign_belt_grant_denied",
                  code==0 and result["allowed"] is False)
            code,result=run("select",safe_state,"-principal","alpha",
                            "-belt","engineering","-expected","1")
            check("normal_generation_CAS_commit",
                  code==0 and result["generation"]==2)
            code,result=run("select",safe_state,"-principal","alpha",
                            "-belt","research","-expected","1")
            check("normal_stale_generation_denied",
                  code!=0 and result["error_code"]=="STALE_GENERATION")
            # Adversarial case 1: the CLI does not bind local caller identity to
            # the -principal flag. This is same-UID, not a cross-user exploit.
            same_dir, target, _ = fresh("principal-spoof")
            code,claimed=run("select",target,"-principal","beta",
                             "-belt","research","-expected","1")
            code2,after=run("read",target)
            finding(
                "same_uid_principal_selection",
                "One same-UID caller can select another principal's belt via a plain flag.",
                code==0 and code2==0 and claimed.get("status")=="COMMITTED" and
                after["generation"]==2 and
                after["state"]["principals"]["beta"]["selected"]=="research",
                {"actor_hint":"alpha", "requested_principal":"beta",
                 "command_status":claimed.get("status"),
                 "generation":after.get("generation")},
                "LOCAL_IDENTITY_NOT_BOUND", "same operating-system UID; filesystem ownership is the actual authority"
            )
            # Adversarial case 2: two aliases point at one existing state inode.
            # Rename replaces the path *of each symlink* instead of the target.
            alias_dir, original, original_init = fresh("path-alias")
            aliases=[alias_dir/"alias-a.json",alias_dir/"alias-b.json"]
            for alias in aliases: alias.symlink_to(original)
            code1,out1=run("select",aliases[0],"-principal","alpha",
                           "-belt","engineering","-expected","1")
            code2,out2=run("select",aliases[1],"-principal","beta",
                           "-belt","research","-expected","1")
            rc_truth,truth=run("read",original)
            rc_a,a_state=run("read",aliases[0])
            rc_b,b_state=run("read",aliases[1])
            finding(
                "symlink_alias_cas_divergence",
                "Two aliases independently report committed generation 2; original remains at 1.",
                all([code1==0,code2==0,rc_truth==0,rc_a==0,rc_b==0]) and
                out1["status"]==out2["status"]=="COMMITTED" and
                truth["generation"]==1 and
                a_state["generation"]==b_state["generation"]==2 and
                not aliases[0].is_symlink() and not aliases[1].is_symlink(),
                {"alias_commits":2, "original_generation":truth.get("generation"),
                 "alias_generations":[a_state.get("generation"),b_state.get("generation")],
                 "original_digest_unchanged":truth.get("sha256")==original_init.get("sha256")},
                "PATH_ALIAS_NOT_CANONICAL", "requires state aliases from a caller; not two writers using one canonical path"
            )
            # Adversarial case 3: JSON decoder permits duplicate keys and
            # normalizes their raw ambiguity into a one-value canonical digest.
            json_dir,json_state,json_init=fresh("duplicate-json")
            raw=json_state.read_text()
            check("canonical_source_contains_one_generation_field",
                  raw.count('"generation"')==1)
            json_state.write_text(raw.replace('"generation":1','"generation":1,"generation":1',1))
            check("duplicate_generation_injected",json_state.read_text().count('"generation"')==2)
            rc,decoded=run("read",json_state)
            finding(
                "duplicate_json_fields_accepted",
                "State read accepts duplicate generation keys without ambiguity error.",
                rc==0 and decoded.get("status")=="OK" and
                decoded.get("generation")==1 and decoded.get("sha256")==json_init["sha256"],
                {"duplicate_generation_keys":2,
                 "normalized_digest_unchanged":decoded.get("sha256")==json_init["sha256"]},
                "AMBIGUOUS_STATE_CANONICALIZED", "requires manually supplied/edited state bytes"
            )
            # Adversarial case 4: a state path below a permissive parent is
            # allowed despite a 0600 state file; tests local path policy only.
            hostile_root=root/"world-writable-parent"
            hostile_root.mkdir()
            hostile_root.chmod(0o777)
            source=root/"world-seed.json"
            source.write_bytes(canonical(seed_state()))
            exposed_state=hostile_root/"state.json"
            code,init=run("init",exposed_state,"-seed",source)
            finding(
                "permissive_state_directory_accepted",
                "Controller initializes state inside 0777 directory without mode/owner rejection.",
                code==0 and init.get("status")=="INITIALIZED" and
                stat.S_IMODE(os.stat(hostile_root).st_mode)==0o777 and
                stat.S_IMODE(os.stat(exposed_state).st_mode)==0o600,
                {"parent_mode":"0777","state_mode":"0600","status":init.get("status")},
                "DIRECTORY_TRUST_UNVALIDATED",
                "parent sandbox is still 0700; no actual cross-UID replacement demonstrated"
            )
            check("no_production_state_touched", all(str(p).startswith(str(root)) for p in
                  (safe_state,target,original,json_state,exposed_state)))
        receipt["harness_pass"]=True
        receipt["security_disposition"]="RED_LOCAL_TRUST_BOUNDARY"
    except Exception as exc:
        receipt["error_class"]=type(exc).__name__
        if isinstance(exc, AssertionError) and exc.args:
            receipt["failed_check"]=str(exc.args[0])[:120]
        receipt["security_disposition"]="UNKNOWN_INCOMPLETE"
    finally:
        (out/"receipt.json").write_text(json.dumps(receipt,sort_keys=True,indent=2)+"\n")
        print("C13_ORIGINAL_GO_BINARY",json.dumps({
            "harness_pass":receipt["harness_pass"],"architecture":args.arch,
            "checks":len(checks),"findings":len(findings),
            "security_disposition":receipt["security_disposition"],
            "failed_check":receipt.get("failed_check"),
            "error_class":receipt.get("error_class")},sort_keys=True),flush=True)
    if not receipt["harness_pass"]:
        return 1
    with (out/"findings.csv").open("w",newline="") as f:
        writer=csv.DictWriter(f,fieldnames=("key","classification","observed","boundary"))
        writer.writeheader()
        writer.writerows({k:r[k] for k in ("key","classification","observed","boundary")}
                          for r in findings)
    rows=[]
    for i,rec in enumerate(findings):
        rows.append(
            '<tr><td>'+html.escape(rec["key"].replace("_"," "))+'</td>'
            '<td>'+html.escape(rec["classification"])+'</td>'
            '<td>Observed</td><td>'+html.escape(rec["boundary"])+'</td></tr>'
        )
    rects=[]
    for i,rec in enumerate(findings):
        y=82+i*65
        rects.append(f'<text x="22" y="{y+17}" font-size="13" fill="#243f55">'
                     +html.escape(rec["key"].replace("_"," "))+
                     f'</text><rect x="310" y="{y}" rx="7" width="270" height="27" fill="#dfebe9"/>'
                     f'<rect x="310" y="{y}" rx="7" width="270" height="27" fill="#a96c45"/>'
                     f'<text x="598" y="{y+19}" font-size="13" fill="#243f55">Observed</text>')
    (out/"findings.svg").write_text(
        '<svg xmlns="http://www.w3.org/2000/svg" width="720" height="410" '
        'viewBox="0 0 720 410" role="img" aria-label="Red team Go controller findings">'
        '<rect width="720" height="410" rx="15" fill="#f3f7fa"/>'
        '<text x="22" y="37" font-size="22" font-family="Arial,sans-serif" '
        'font-weight="bold" fill="#243f55">Original Go controller · negative screen</text>'
        '<g font-family="Arial,sans-serif">'+''.join(rects)+'</g>'
        '<text x="22" y="376" font-size="14" font-family="Arial,sans-serif" '
        'fill="#526b79">Synthetic same-UID test only · not native gateway exploit evidence</text>'
        '</svg>'
    )
    style=(
        '<style>body{background:#edf3f7;color:#243f55;margin:0;font:15px Arial,sans-serif}'
        'main{max-width:1180px;margin:auto;padding:43px 28px}'
        'h1{font-size:35px;margin:6px 0 15px}'
        '.lead{max-width:900px;color:#516c7c;line-height:1.55}'
        '.cards{display:flex;flex-wrap:wrap;gap:15px;margin-top:24px}'
        '.card{background:white;border:1px solid #cbdce6;border-radius:12px;padding:22px}'
        '.card b{display:block;font-size:30px}.card span{font-size:12px;color:#56788a}'
        'article{background:white;border:1px solid #cbdce6;border-radius:12px;padding:24px;margin-top:25px}'
        '.scroll{overflow-x:auto}table{border-collapse:collapse;min-width:850px;width:100%}'
        'td,th{text-align:left;padding:14px 12px;border-bottom:1px solid #e3ebee;font-size:12px}'
        'th{text-transform:uppercase;letter-spacing:1px;font-size:11px}'
        'img{max-width:720px;width:100%}.note{border-left:3px solid #ad794a;'
        'background:#fffaf0;padding:16px;line-height:1.55;color:#60533e}a{color:#176982}'
        '</style>'
    )
    page=(
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Tool Belt C13 Go controller adversarial findings</title>'+style+
      '<main><p>PUBLIC SYNTHETIC · IMMUTABLE ORIGINAL NATIVE BINARY</p>'
      '<h1>Tool Belt C13 — local trust-boundary findings</h1>'
      '<p class="lead">Four adverse behaviors reproduced using the exact native Go CLI '
      'from the C11 public-runner artifact, with synthetic temporary state and no rebuild. '
      'The test harness passes when it faithfully detects the problems; the controller '
      'security disposition remains RED for unrestricted actor-facing deployment.</p>'
      '<section class="cards"><div class="card"><b>4</b><span>Observed local trust gaps</span></div>'
      '<div class="card"><b>'+str(len(checks))+'</b><span>Harness assertions passed</span></div>'
      '<div class="card"><b>0</b><span>Protected or remote effects</span></div>'
      '<div class="card"><b>'+html.escape(args.arch.upper())+
      '</b><span>Original native binary</span></div></section>'
      '<article><img src="findings.svg" alt="Four observed controller trust boundaries"></article>'
      '<article><h2>Actual original binary observations</h2><div class="scroll"><table>'
      '<thead><tr><th>Case</th><th>Finding</th><th>Disposition</th>'
      '<th>Required precondition</th></tr></thead><tbody>'
      +''.join(rows)+'</tbody></table></div></article>'
      '<p class="note"><strong>Red-team boundary:</strong> The original CLI has no '
      'actor authentication and relies on OS filesystem authority. State alias and '
      'permissive-directory findings require untrusted state paths; no separate UID '
      'or real-world exploitation was demonstrated. This is not a vulnerability claim '
      'against pinned Agentgateway JWT/CEL. Hardening options are canonical trusted '
      'paths, restrictive directory ownership/mode, no-follow locks, strict JSON duplicate '
      'rejection, and an authenticated control-plane interface.</p>'
      '<p><a href="receipt.json">Raw test receipt</a> · '
      '<a href="findings.csv">Findings CSV</a></p></main></html>'
    )
    (out/"index.html").write_text(page)
    return 0

if __name__=="__main__":
    raise SystemExit(main())
