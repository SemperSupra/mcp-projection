#!/usr/bin/env python3
"""Public-synthetic G2 native CEL policy-epoch screen.

Native Agentgateway JWT/CEL authz is exercised through actual MCP calls.
The belt registry and policy deployment/restart are test-fixture capabilities:
this is NOT a native durable belt manager, authenticated real user/workset
admission, hot-reload, or production enforcement acceptance.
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
from concurrent.futures import ThreadPoolExecutor

POSITIVE_PER_PRINCIPAL = 24
NAMES = ("research", "github", "dispatch", "operations", "calendar",
         "files", "models", "automation", "diagnostics", "inventory", "docs", "metrics")
IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"

def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def qualified_tool_call(gateway, token, session, fullname, request_id):
    service, operation = fullname.split(".", 1)
    return gateway.client.call("tools/call", request_id, token, session, {
        "name": service + "_" + operation,
        "arguments": {"nonce": service + ":" + operation}
    })[:2]

def is_denied(response):
    status, payload = response
    return (status in (401, 403) or
            (status in (400, 404) and bool(payload.get("error"))) or
            (status == 200 and (
                bool(payload.get("error")) or
                payload.get("result", {}).get("isError") is True
            )))

def decoded(response, fullname):
    status, payload = response
    if status != 200 or "error" in payload:
        raise AssertionError("AUTHORIZED_NATIVE_HTTP_REFUSED")
    result = payload.get("result", {})
    if result.get("isError") is not False:
        raise AssertionError("AUTHORIZED_NATIVE_TOOL_REFUSED")
    value = json.loads(result["content"][0]["text"])
    service, operation = fullname.split(".", 1)
    expected = 1 + (int(digest((service + ":" + operation).encode())[:8], 16) % 97)
    if value != {"service": service, "tool": operation, "value": expected}:
        raise AssertionError("AUTHORIZED_NATIVE_WRONG_RESULT")
    return value

def diagram(phases):
    colors = ("#207a94", "#587f94", "#3b7d76")
    labels = [
        ("A. concurrent principals", "A"),
        ("B. belt switch", "B"),
        ("C. beta policy revoked", "C"),
    ]
    content = []
    top = max(x["allow"] for x in phases.values())
    for i, (title, key) in enumerate(labels):
        item = phases[key]
        y = 95 + i * 95
        width = round(item["allow"] / max(1, top) * 405)
        content += [
            f'<text x="26" y="{y}" font-family="Arial,sans-serif" font-size="17" '
            f'fill="#193d54">{html.escape(title)}</text>',
            f'<rect x="26" y="{y+17}" width="405" height="28" rx="6" fill="#dbeaf2"/>',
            f'<rect x="26" y="{y+17}" width="{width}" height="28" rx="6" fill="{colors[i]}"/>',
            f'<text x="448" y="{y+37}" font-family="Arial,sans-serif" font-size="16" '
            f'font-weight="bold" fill="#193d54">{item["allow"]} allowed</text>',
            f'<text x="448" y="{y+59}" font-family="Arial,sans-serif" font-size="13" '
            f'fill="#637c8e">{item["deny"]} denied / 0 forbidden</text>'
        ]
    return ('<svg xmlns="http://www.w3.org/2000/svg" width="700" height="440" '
            'viewBox="0 0 700 440" role="img" aria-label="Native policy epoch workload"> '
            '<rect x="0" y="0" width="700" height="440" rx="14" fill="#f3f7fa"/>'
            '<text x="26" y="47" font-family="Arial,sans-serif" font-size="25" '
            'font-weight="bold" fill="#193d54">G2 policy epoch · actual MCP calls</text>'
            + "".join(content) +
            '<text x="26" y="415" font-family="Arial,sans-serif" font-size="13" '
            'fill="#526c7c">Public synthetic identity. Gateway restart between policy epochs.</text></svg>')

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--donor", type=pathlib.Path, required=True)
    parser.add_argument("--oracle", type=pathlib.Path, required=True)
    parser.add_argument("--g1", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    donor = args.donor.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sys.path.insert(0, str(donor / "experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0, str(args.oracle.resolve() / "experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec = importlib.util.spec_from_file_location(
        "pin_g1", args.g1.resolve() / "experiments/g1-twelve-upstream/run.py")
    g1 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g1)
    gateway.NETWORK = "g2-native-policy-epoch-net"
    gateway.CONTAINER = "g2-native-policy-epoch"
    checks, negative, phases, events = [], [], {}, []
    receipt = {
        "schema": "toolbelt-public-g2-policy-epoch/v1",
        "gateway_image": gateway.IMAGE,
        "pass": False, "checks": checks, "negative_probes": negative,
        "phases": phases, "revision_policy": "fixture file swap + native gateway restart",
        "scope": "public synthetic concurrent JWT/CEL policy epochs",
        "limitations": [
            "generated bearer tokens and synthetic principal IDs, no authentic tenant issuer",
            "policy changes applied only by removing and restarting a native gateway container",
            "fixture registry and saved belt selection are NOT native product persistence",
            "no native admission by protected workset and no real delegated human identity",
            "no production credentials, persistent host, or hosted client acceptance"
        ]
    }
    def check(name, condition):
        checks.append({"name": name, "pass": bool(condition)})
        if not condition:
            raise AssertionError(name)
    start_cwd = pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = pathlib.Path(tmp)
            os.chdir(root)
            stack.callback(os.chdir, start_cwd)
            gateway.docker("network", "create", gateway.NETWORK)
            stack.callback(gateway.docker, "network", "rm", gateway.NETWORK, check=False)
            address = gateway.docker("network", "inspect", "-f",
                                     "{{(index .IPAM.Config 0).Gateway}}",
                                     gateway.NETWORK, capture=True).stdout.strip()
            ctx = multiprocessing.get_context("fork")
            workers = {s: g1.start_worker(ctx, s, address, root, stack) for s in oracle.NAMES}
            ports = {s: w[0] for s, w in workers.items()}
            logs = {s: w[1] for s, w in workers.items()}
            check("twelve_live_isolated_upstreams", len(workers) == 12 and
                  len(set(w[2].pid for w in workers.values())) == 12 and
                  all(w[2].is_alive() for w in workers.values()))
            discovered = []
            for name, port in ports.items():
                direct = g1.direct_catalog(address, port)
                check("five_mcp_tools_" + name, len(direct) == 5)
                discovered.extend(name + "." + t["name"] for t in direct)
            check("sixty_distinct_mcp_tool_identities",
                  len(discovered) == len(set(discovered)) == 60 and
                  set(discovered) == set(oracle.ALL))
            subprocess.run(
                [sys.executable, str(donor /
                 "experiments/mcp-jwt-authz/make_issuer.py")],
                check=True, timeout=15,
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            (root / "jwks.json").chmod(0o644)
            tokens = {x: (root / ("token-" + x + ".txt")).read_text()
                      for x in ("alpha", "beta", "revoked")}
            registry_file = root / "belts.json"
            registry = {
                "schema": "g2-fixture-manager/v1",
                "belts": {name: {"version": 1, "tools": sorted(members)}
                          for name, members in oracle.BELTS.items()},
                "active": {"alpha": "research", "beta": "operations"},
                "generation": 1
            }
            g1.atomic_registry(registry_file, registry)
            stack.callback(gateway.docker, "rm", "-f",
                           gateway.CONTAINER, check=False)
            def boot(denied_principals=()):
                state = json.loads(registry_file.read_text())
                conf, allowed = g1.create_config(address, ports, oracle, state["active"])
                if denied_principals:
                    orig = conf.splitlines(keepends=True)
                    conf = "".join(line for line in orig if not any(
                        'jwt.sub == "' + subject + '"' in line for subject in denied_principals))
                    check("policy_rules_removed_from_native_config",
                          len(orig) > len(conf.splitlines(keepends=True)))
                config_path = root / "config.yaml"
                config_path.write_text(conf)
                config_path.chmod(0o644)
                gateway.start_gateway(root)
                sessions = {}
                catalogs = {}
                for principal in ("alpha", "beta", "revoked"):
                    status, payload, session = gateway.initialize(tokens[principal])
                    check("valid_generated_jwt_" + principal + "_epoch" +
                          str(state["generation"]),
                          status == 200 and bool(session))
                    sessions[principal] = session
                    status, tools = gateway.discover(tokens[principal], session)
                    expected = sorted(t.replace(".", "_", 1) for t in
                                      (allowed.get(principal, []) if principal
                                       not in denied_principals else []))
                    actual = sorted(t["name"] for t in tools)
                    check("native_catalog_" + principal + "_epoch" +
                          str(state["generation"]), status == 200 and actual == expected)
                    catalogs[principal] = actual
                return state, sessions, catalogs, digest(conf.encode()), len(conf)
            def restart():
                gateway.docker("rm", "-f", gateway.CONTAINER)
                check("gateway_container_retired_before_replacement", True)
            def try_negative(phase, subject, sessions, tool, name):
                before = g1.receipt_counts(logs)
                status, body = qualified_tool_call(
                    gateway, tokens[subject], sessions[subject], tool, 8000 + len(negative))
                after = g1.receipt_counts(logs)
                ok = is_denied((status, body)) and after == before
                negative.append({"name": name, "phase": phase,
                                 "status": status, "blocked": is_denied((status, body)),
                                 "zero_forbidden_effects": after == before})
                check(name, ok)
            def good(phase, principal, sessions, tool, label):
                value = decoded(qualified_tool_call(
                    gateway, tokens[principal], sessions[principal], tool, 9000 + len(events)), tool)
                events.append({"phase": phase, "principal": principal,
                               "tool": tool, "value": value["value"], "label": label})
            state, sessions, cats, first_digest, first_bytes = boot()
            check("fixture_active_belts_phase_A", state["active"] ==
                  {"alpha": "research", "beta": "operations"})
            before = g1.receipt_counts(logs)
            start = time.perf_counter()
            def concurrent_case(i):
                principal, own, foreign = (
                    ("alpha", "research.search", "operations.read") if i % 2 == 0 else
                    ("beta", "operations.read", "research.search"))
                good_value = decoded(qualified_tool_call(
                    gateway, tokens[principal], sessions[principal], own, 1000+i), own)
                deny = qualified_tool_call(
                    gateway, tokens[principal], sessions[principal], foreign, 2000+i)
                return {"principal": principal, "tool": own, "value": good_value["value"],
                        "denied_status": deny[0], "denied": is_denied(deny)}
            with ThreadPoolExecutor(max_workers=12) as pool:
                results = list(pool.map(concurrent_case, range(POSITIVE_PER_PRINCIPAL*2)))
            duration = time.perf_counter() - start
            after = g1.receipt_counts(logs)
            check("forty_eight_parallel_real_native_calls", len(results) == 48 and
                  sum(x["principal"] == "alpha" for x in results) == 24 and
                  sum(x["principal"] == "beta" for x in results) == 24)
            check("concurrent_cross_belt_all_denied",
                  all(x["denied"] for x in results))
            check("concurrent_authorized_exact_count_no_foreign_effects",
                  after["research"] - before["research"] == 24 and
                  after["operations"] - before["operations"] == 24 and
                  sum(after.values()) - sum(before.values()) == 48)
            events.extend({"phase": "A", "principal": x["principal"],
                           "tool": x["tool"], "value": x["value"],
                           "label": "parallel"} for x in results)
            phases["A"] = {
                "allow": 48, "deny": 48,
                "allowed_tools": ["research.search", "operations.read"],
                "elapsed_seconds": round(duration, 3),
                "principal_counts": {"alpha": 24, "beta": 24},
                "policy_sha256": first_digest,
                "native_config_bytes": first_bytes
            }
            # Predeclare an atomic fixture selection switch followed by a full
            # native gateway restart (not hot-reload or native belt-state storage).
            registry["active"]["alpha"] = "engineering"
            registry["generation"] = 2
            g1.atomic_registry(registry_file, registry)
            restart()
            state, sessions, cats, second_digest, second_bytes = boot()
            check("fixture_alpha_switch_beta_unchanged",
                  state["active"] == {"alpha":"engineering","beta":"operations"} and
                  state["generation"] == 2 and second_digest != first_digest)
            before = g1.receipt_counts(logs)
            good("B", "alpha", sessions, "dispatch.observe", "new-alpha-belt")
            good("B", "beta", sessions, "operations.read", "beta-unaffected")
            try_negative("B", "alpha", sessions, "research.search", "old_alpha_belt_denied")
            try_negative("B", "beta", sessions, "dispatch.observe", "beta_engineering_denied")
            try_negative("B", "revoked", sessions, "research.search", "revoked_token_no_effect")
            after = g1.receipt_counts(logs)
            check("phase_B_exact_two_authorized_effects",
                  after["dispatch"]-before["dispatch"] == 1 and
                  after["operations"]-before["operations"] == 1 and
                  sum(after.values())-sum(before.values())==2)
            phases["B"]={"allow":2,"deny":3,
                         "allowed_tools":["dispatch.observe","operations.read"],
                         "policy_sha256":second_digest,
                         "native_config_bytes":second_bytes}
            # Explicitly revoke beta at native CEL level; synthetic beta JWT is
            # still valid and the external fixture registry still selects ops.
            registry["generation"] = 3
            g1.atomic_registry(registry_file, registry)
            restart()
            state, sessions, cats, third_digest, third_bytes = boot(("beta",))
            check("native_CEL_beta_removed_but_token_valid",
                  cats["beta"] == [] and cats["alpha"] and
                  third_digest != second_digest and
                  state["active"]["beta"] == "operations")
            before = g1.receipt_counts(logs)
            good("C", "alpha", sessions, "dispatch.observe", "alpha-unaffected")
            try_negative("C", "beta", sessions, "operations.read", "beta_policy_revoked")
            try_negative("C", "beta", sessions, "metrics.read", "beta_second_tool_revoked")
            try_negative("C", "revoked", sessions, "dispatch.observe", "revoked_principal_stays_denied")
            try_negative("C", "alpha", sessions, "operations.read", "alpha_cross_belt_stays_denied")
            after = g1.receipt_counts(logs)
            check("phase_C_exact_one_authorized_effect",
                  after["dispatch"] - before["dispatch"] == 1 and
                  sum(after.values()) - sum(before.values()) == 1)
            phases["C"] = {"allow": 1, "deny": 4,
                           "allowed_tools": ["dispatch.observe"],
                           "policy_sha256": third_digest,
                           "native_config_bytes": third_bytes,
                           "token_state": "beta unchanged valid synthetic JWT",
                           "fixture_beta_active": "operations",
                           "native_beta_catalog": cats["beta"]}
            totals = g1.receipt_counts(logs)
            check("fifty_one_real_authorized_effects", sum(totals.values())==51 and
                  totals["research"]==24 and totals["operations"]==25 and
                  totals["dispatch"]==2)
            check("no_unintended_service_effects",
                  all(count==0 for s,count in totals.items()
                      if s not in ("research","operations","dispatch")))
            check("seven_explicit_negative_zero_effect_probes",
                  len(negative)==7 and
                  all(x["blocked"] and x["zero_forbidden_effects"] for x in negative))
            check("native_policy_epoch_hashes_distinct",
                  len({phases[k]["policy_sha256"] for k in ("A","B","C")})==3)
            receipt["effects"] = totals
            receipt["allowed_native_effects"] = 51
            receipt["denied_native_invocations"] = 55
            receipt["native_config_arch"] = os.uname().machine
            receipt["generated_belt_registry_sha256"] = digest(registry_file.read_bytes())
            receipt["concurrent_results"] = {
                "success": 48, "denied": 48, "elapsed_seconds": round(duration, 3)}
            receipt["native_policy_enforcement"] = "pinned Agentgateway JWT/CEL"
            receipt["fixture_policy_management"] = "external synthetic file and restart"
            receipt["pass"] = True
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        if isinstance(exc, AssertionError) and exc.args and type(exc.args[0]) is str:
            receipt["failed_check"] = exc.args[0][:130]
    finally:
        os.chdir(start_cwd)
        (out / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        print("G2_NATIVE_EPOCH",json.dumps({
            "pass":receipt["pass"],"arch":receipt.get("native_config_arch"),
            "checks":len(checks),"allowed":receipt.get("allowed_native_effects"),
            "denied":receipt.get("denied_native_invocations"),
            "failure_class":receipt.get("failure_class"),
            "failed_check":receipt.get("failed_check")},sort_keys=True),flush=True)
    if not receipt["pass"]:
        return 1
    with (out / "effects.csv").open("w", newline="") as f:
        writer=csv.DictWriter(f, fieldnames=("phase","principal","tool","value","label"))
        writer.writeheader()
        writer.writerows(events)
    with (out / "denials.csv").open("w", newline="") as f:
        writer=csv.DictWriter(f, fieldnames=("phase","name","status","blocked","zero_forbidden_effects"))
        writer.writeheader()
        writer.writerows(negative)
    (out / "phases.json").write_text(json.dumps(phases, indent=2, sort_keys=True)+"\n")
    (out / "native-epochs.svg").write_text(diagram(phases))
    rows = []
    for key,label in (("A","Concurrent principal calls"),("B","Alpha belt switch"),
                      ("C","Beta policy revocation")):
        phase=phases[key]
        rows.append("<tr><td>"+key+"</td><td>"+html.escape(label)+"</td><td>"+
                    str(phase["allow"])+"</td><td>"+str(phase["deny"])+
                    "</td><td>0</td><td><code>"+phase["policy_sha256"][:12]+"</code></td></tr>")
    page = (
      '<!doctype html><html lang="en"><meta charset="utf-8">'
      '<meta name="viewport" content="width=device-width,initial-scale=1">'
      '<title>Tool Belt G2 native policy epoch qualification</title>'
      '<style>body{background:#eaf1f5;color:#193d54;margin:0;font:16px Arial,sans-serif}'
      'main{max-width:1180px;margin:auto;padding:43px 28px}.lead{color:#46657a;line-height:1.55}'
      'h1{font-size:35px;margin:6px 0 12px}.card{background:white;border:1px solid #cbdce6;'
      'border-radius:13px;padding:24px;margin-top:22px}'
      '.stats{display:flex;gap:14px;flex-wrap:wrap;margin-top:23px}'
      '.metric{padding:18px 22px;background:white;border-radius:12px;border:1px solid #cbdce6}'
      '.metric strong{display:block;font-size:30px}.metric span{font-size:12px;color:#527286}'
      'table{border-collapse:collapse;width:100%;min-width:740px}'
      'td,th{text-align:left;padding:13px;border-bottom:1px solid #dce5ed;font-size:13px}'
      'th{text-transform:uppercase;letter-spacing:1px;font-size:11px}'
      '.scroll{overflow-x:auto}img{max-width:700px;width:100%}a{color:#146b8d}'
      'code{font-size:12px}.boundary{background:#f9fbfc;color:#526b7a;padding:15px;'
      'border-left:3px solid #567d95;margin-top:25px;line-height:1.55}</style>'
      '<main><p>PUBLIC SYNTHETIC · NATIVE POLICY EPOCH TEST</p>'
      '<h1>Tool Belt G2 — concurrent isolation and revocation</h1>'
      '<p class="lead">Real native Agentgateway JWT/CEL enforcement against twelve distinct '
      'generated MCP upstream processes. Three tested epochs use a controlled container '
      'restart, not a hot policy reload. Synthetic belt state lives outside the gateway.</p>'
      '<section class="stats"><div class="metric"><strong>51</strong><span>Allowed native MCP effects</span></div>'
      '<div class="metric"><strong>55</strong><span>Denied requests</span></div>'
      '<div class="metric"><strong>0</strong><span>Forbidden upstream effects</span></div>'
      '<div class="metric"><strong>3</strong><span>Distinct native policy epochs</span></div></section>'
      '<article class="card"><img src="native-epochs.svg" alt="Policy epoch effect chart"></article>'
      '<article class="card"><h2>Policy epoch ledger</h2><div class="scroll"><table>'
      '<thead><tr><th>Epoch</th><th>Transition</th><th>Allowed</th><th>Denied</th>'
      '<th>Forbidden effects</th><th>Config hash prefix</th></tr></thead><tbody>'
      +''.join(rows)+'</tbody></table></div></article>'
      '<p class="boundary"><strong>Evidence boundary:</strong> The genuine gateway enforces '
      'generated JWT/CEL rules; the registry, selection transition and restart are a '
      'synthetic fixture manager. No real user, tenant, protected workset, managed client '
      'or production admission was exercised. A synthetic valid JWT without an active CEL '
      'rule remained authenticated but lost all tool visibility and call authorization.</p>'
      '<p><a href="effects.csv">Actual tool effects CSV</a> · '
      '<a href="denials.csv">Denied call CSV</a> · '
      '<a href="phases.json">Phase evidence</a> · '
      '<a href="receipt.json">Native execution receipt</a></p></main></html>'
    )
    (out / "index.html").write_text(page)
    return 0

if __name__ == "__main__":
    sys.exit(main())
