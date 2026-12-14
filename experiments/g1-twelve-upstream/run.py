#!/usr/bin/env python3
"""Public-only G1 runtime workcell: 12 real MCP endpoints, 60 native tools, 3 fixture-managed belts.

The authentic native enforcement boundary is the pinned Agentgateway JWT/CEL runtime.
Saved belt state, selection, and policy compilation are test-fixture capabilities,
NOT claims about native belt persistence, tenant identity, or protected admission.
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
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

def canonical(x):
    return json.dumps(x, sort_keys=True, separators=(",", ":")).encode()

def sha(raw):
    return hashlib.sha256(raw).hexdigest()

def worker(service, address, log_file, pipe):
    operations = ("search", "read", "observe", "write", "admin")
    class Endpoint(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass
        def respond(self, obj, code=200):
            b = canonical(obj)
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(b)))
            self.end_headers()
            self.wfile.write(b)
        def do_GET(self):
            self.send_response(200 if self.path == "/health" else 404)
            self.end_headers()
        def do_POST(self):
            if self.path != "/mcp":
                self.send_error(404)
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))
                if not 0 < n <= 32768:
                    raise ValueError()
                q = json.loads(self.rfile.read(n))
                method = q["method"]
                if method == "initialize":
                    result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}},
                              "serverInfo": {"name": service, "version": "1"}}
                elif method == "tools/list":
                    result = {"tools": [
                        {"name": name, "description": "Synthetic " + service + "." + name,
                         "inputSchema": {"type": "object",
                             "properties": {"nonce": {"type": "string", "const": service + ":" + name}},
                             "required": ["nonce"], "additionalProperties": False}}
                        for name in operations]}
                elif method == "tools/call":
                    p = q["params"]
                    name = p["name"]
                    if name not in operations or p.get("arguments") != {"nonce": service + ":" + name}:
                        result = {"isError": True, "content": [{"type": "text", "text": "invalid synthetic arguments"}]}
                    else:
                        value = 1 + (int(sha((service + ":" + name).encode())[:8], 16) % 97)
                        with open(log_file, "a", encoding="utf-8") as f:
                            f.write(json.dumps({"tool": service + "." + name, "value": value}) + "\n")
                        result = {"isError": False, "content": [{"type": "text",
                                  "text": json.dumps({"service": service, "tool": name, "value": value})}]}
                elif isinstance(method, str) and method.startswith("notifications/"):
                    self.send_response(202)
                    self.end_headers()
                    return
                else:
                    self.respond({"jsonrpc": "2.0", "id": q.get("id"),
                                  "error": {"code": -32601, "message": "Method not found"}})
                    return
                self.respond({"jsonrpc": "2.0", "id": q.get("id"), "result": result})
            except (ValueError, KeyError, TypeError, AttributeError):
                self.send_error(400)
    try:
        server = ThreadingHTTPServer((address, 0), Endpoint)
        pipe.send(server.server_address[1])
        pipe.close()
        server.serve_forever()
    except Exception:
        try:
            pipe.send(None)
        except Exception:
            pass
        raise

def start_worker(ctx, service, address, root, stack):
    a, b = ctx.Pipe(False)
    logfile = root / ("effects-" + service + ".jsonl")
    proc = ctx.Process(target=worker, args=(service, address, str(logfile), b), daemon=True)
    proc.start()
    b.close()
    if not a.poll(8):
        raise AssertionError("upstream_start_timeout_" + service)
    port = a.recv()
    a.close()
    if port is None or proc.exitcode is not None:
        raise AssertionError("upstream_start_failed_" + service)
    def retire():
        if proc.is_alive():
            proc.terminate()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join(5)
    stack.callback(retire)
    return port, logfile, proc

def direct_catalog(address, port):
    q = canonical({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
    req = urllib.request.Request("http://" + address + ":" + str(port) + "/mcp",
                                 data=q, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)["result"]["tools"]

def create_config(address, ports, oracle, active):
    lines = ["binds:", "- port: 39200", "  listeners:", "  - routes:",
             "    - matches:", "      - path:", "          exact: /mcp",
             "      policies:", "        mcpAuthentication:", "          mode: strict",
             "          issuer: https://issuer.invalid/m1",
             "          audiences: [m1-synthetic-client]", "          jwks:",
             "            file: /keys/jwks.json", "          resourceMetadata:",
             "            resource: http://127.0.0.1:39200/mcp",
             "            scopesSupported: [read:all]", "            bearerMethodsSupported: [header]",
             "        mcpAuthorization:", "          rules:"]
    policy_tools = {}
    for principal in ("alpha", "beta"):
        belt = active[principal]
        allowed = sorted(t for t in oracle.BELTS[belt]
                         if oracle.evaluate("agent:" + principal, belt, t, belt))
        policy_tools[principal] = allowed
        for qualified in allowed:
            svc, name = qualified.split(".", 1)
            lines.append("          - 'jwt.sub == \"" + principal +
                         "\" && mcp.tool.target == \"" + svc +
                         "\" && mcp.tool.name == \"" + name + "\"'")
    lines += ["      backends:", "      - mcp:", "          targets:"]
    for service, port in ports.items():
        lines += ["          - name: " + service, "            mcp:",
                  "              host: http://" + address + ":" + str(port) + "/mcp"]
    return "\n".join(lines) + "\n", policy_tools

def atomic_registry(path, registry):
    tmp = path.with_suffix(".tmp")
    tmp.write_bytes(canonical(registry))
    os.replace(tmp, path)

def receipt_counts(logs):
    return {service: sum(1 for line in path.read_text().splitlines() if line)
            if path.exists() else 0 for service, path in logs.items()}

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--donor", type=pathlib.Path, required=True)
    parser.add_argument("--oracle", type=pathlib.Path, required=True)
    parser.add_argument("--product", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    a = parser.parse_args()
    out = a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    donor = a.donor.resolve()
    sys.path.insert(0, str(donor / "experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0, str(a.oracle.resolve() / "experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec = importlib.util.spec_from_file_location("public_c4", a.product.resolve() /
                                   "experiments/gateway-product-output/run.py")
    c4 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(c4)
    gateway.NETWORK = "g1-twelve-upstream-net"
    gateway.CONTAINER = "g1-twelve-upstream-native"
    checks, products, captures = [], {}, {}
    result = {"schema": "toolbelt-public-g1-native-twelve-v1", "pass": False,
              "checks": checks, "products": products, "captured_cases": captures,
              "gateway_image": gateway.IMAGE,
              "limitations": ["public synthetic subjects and issuer only",
                              "belt registry/switch/restart is a fixture manager, not native gateway belt persistence",
                              "JWT/CEL enforcement is native gateway, but not a real provider or workset grant",
                              "no real client entitlement, tenant OAuth, signed deployment or production promotion"]}
    def check(name, cond):
        checks.append({"name": name, "pass": bool(cond)})
        if not cond:
            raise AssertionError(name)
    original_cwd = pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as tmp, contextlib.ExitStack() as stack:
            root = pathlib.Path(tmp)
            os.chdir(root)
            stack.callback(os.chdir, original_cwd)
            gateway.docker("network", "create", gateway.NETWORK)
            stack.callback(gateway.docker, "network", "rm", gateway.NETWORK, check=False)
            address = gateway.docker("network", "inspect", "-f",
                                     "{{(index .IPAM.Config 0).Gateway}}",
                                     gateway.NETWORK, capture=True).stdout.strip()
            ctx = multiprocessing.get_context("fork")
            workers = {s: start_worker(ctx, s, address, root, stack) for s in oracle.NAMES}
            ports = {s: w[0] for s, w in workers.items()}
            logs = {s: w[1] for s, w in workers.items()}
            check("twelve_independent_live_processes", len(workers) == 12 and
                  len(set(p.pid for _, _, p in workers.values())) == 12 and
                  all(p.is_alive() for _, _, p in workers.values()))
            discovered = []
            schema_hashes = []
            for service, port in ports.items():
                listed = direct_catalog(address, port)
                check("five_direct_native_tools_" + service,
                      sorted(x["name"] for x in listed) == sorted(oracle.TOOLS))
                for tool in listed:
                    tool_id = service + "." + tool["name"]
                    discovered.append(tool_id)
                    schema_hashes.append(sha(canonical(tool["inputSchema"])))
            check("sixty_distinct_direct_tools", len(discovered) == len(set(discovered)) == 60)
            check("sixty_distinct_native_schemas", len(set(schema_hashes)) == 60)
            check("same_oracle_catalog_names", set(discovered) == set(oracle.ALL))
            known = ("research", "engineering", "operations", "unknown")
            pnames = ("agent:alpha", "agent:beta", "agent:revoked", "agent:unknown")
            oracle_count = sum(oracle.evaluate(p, b, tool, selected)
                               for p in pnames for b in known for selected in known
                               for tool in sorted(oracle.ALL))
            check("exhaustive_3840_reference_vectors_14_allow", oracle_count == 14)
            check("three_versioned_saved_belts", len(oracle.BELTS) == 3)
            registry_file = root / "belts.json"
            registry = {"schema": "g1-fixture-belt-registry/v1",
                        "belts": {name: {"version": 1, "tools": sorted(members)}
                                  for name, members in oracle.BELTS.items()},
                        "active": {"alpha": "research", "beta": "operations"}}
            atomic_registry(registry_file, registry)
            subprocess.run([sys.executable, str(donor /
                            "experiments/mcp-jwt-authz/make_issuer.py")],
                           check=True, timeout=15, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            (root / "jwks.json").chmod(0o644)
            tokens = {x: (root / ("token-" + x + ".txt")).read_text()
                      for x in ("alpha", "beta", "revoked")}
            stack.callback(gateway.docker, "rm", "-f", gateway.CONTAINER, check=False)
            def boot():
                state = json.loads(registry_file.read_text())
                active = state["active"]
                config, policy_tools = create_config(address, ports, oracle, active)
                (root / "config.yaml").write_text(config)
                (root / "config.yaml").chmod(0o644)
                gateway.start_gateway(root)
                sessions = {}
                for principal in ("alpha", "beta", "revoked"):
                    status, _, sess = gateway.initialize(tokens[principal])
                    check("initialize_" + principal + "_" + active["alpha"],
                          status == 200 and bool(sess))
                    sessions[principal] = sess
                    code, listed = gateway.discover(tokens[principal], sess)
                    wanted = sorted(t.replace(".", "_", 1) for t in policy_tools.get(principal, []))
                    check("native_catalog_" + principal + "_" + active["alpha"],
                          code == 200 and sorted(x["name"] for x in listed) == wanted)
                return active, sessions
            def call(principal, sessions, target):
                svc, op = target.split(".", 1)
                return gateway.client.call("tools/call", 13, tokens[principal],
                    sessions[principal], {"name": svc + "_" + op,
                                         "arguments": {"nonce": svc + ":" + op}})[:2]
            def valid(response):
                status, payload = response
                check("native_authorized_response", status == 200 and
                      "error" not in payload and
                      payload.get("result", {}).get("isError") is not True)
                return json.loads(payload["result"]["content"][0]["text"])
            def denied(response):
                status, payload = response
                return c4.refused(status, payload)
            def probe_denied(name, principal, sessions, tool):
                before = receipt_counts(logs)
                status, payload = call(principal, sessions, tool)
                check(name, denied((status, payload)) and before == receipt_counts(logs))
                captures[name] = {"http_status": status, "zero_forbidden_effects": True}
            def product(label, principal, belt, sessions, tool_ids):
                entries = []
                for tool in tool_ids:
                    check("oracle_allowed_" + label + "_" + tool,
                          oracle.evaluate("agent:" + principal, belt, tool, belt))
                    obj = valid(call(principal, sessions, tool))
                    svc, op = tool.split(".", 1)
                    check("actual_native_output_bound_" + tool,
                          obj["service"] == svc and obj["tool"] == op and
                          obj["value"] == 1 + int(sha((svc + ":" + op).encode())[:8], 16) % 97)
                    entries.append((tool, obj["value"]))
                values = [value for _, value in entries]
                summary = {"title": label.title() + " selected belt output",
                           "periods": [name for name, _ in entries], "values": values,
                           "total": sum(values), "peak": max(values),
                           "mean": round(sum(values) / len(values), 2)}
                raw = c4.svg(summary).encode()
                svg_file = label + ".svg"
                (out / svg_file).write_bytes(raw)
                with (out / (label + ".csv")).open("w", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(["tool", "value"])
                    writer.writerows(entries)
                (out / (label + ".json")).write_text(json.dumps(summary, sort_keys=True, indent=2) + "\n")
                products[label] = {"principal": principal, "belt": belt,
                                   "tools": tool_ids, "total": summary["total"],
                                   "svg": svg_file, "svg_sha256": sha(raw)}
            state, sessions = boot()
            product("research", "alpha", "research", sessions,
                    ["research.search", "github.read", "docs.search"])
            product("operations", "beta", "operations", sessions,
                    ["operations.write", "metrics.read", "automation.observe"])
            for name, principal, tool in (
                ("alpha_cross_belt", "alpha", "operations.write"),
                ("beta_cross_belt", "beta", "research.search"),
                ("beta_unlisted_admin", "beta", "operations.admin"),
                ("revoked_no_effect", "revoked", "research.search"),
                ("alpha_unlisted_granted_tool", "alpha", "dispatch.observe")):
                probe_denied(name, principal, sessions, tool)
            registry["active"]["alpha"] = "engineering"
            atomic_registry(registry_file, registry)
            gateway.docker("rm", "-f", gateway.CONTAINER)
            state, sessions = boot()
            check("fixture_atomic_switch_alpha", state["alpha"] == "engineering")
            product("engineering", "alpha", "engineering", sessions,
                    ["dispatch.observe", "inventory.read", "diagnostics.observe"])
            probe_denied("research_after_switch", "alpha", sessions, "research.search")
            probe_denied("beta_cannot_enter_engineering", "beta", sessions, "dispatch.observe")
            gateway.docker("rm", "-f", gateway.CONTAINER)
            state, sessions = boot()
            check("fixture_registry_survives_gateway_restart",
                  state == {"alpha": "engineering", "beta": "operations"} and
                  registry_file.exists())
            probe_denied("old_selection_still_denied_after_restart", "alpha", sessions, "research.search")
            totals = receipt_counts(logs)
            check("nine_real_permitted_native_effects", sum(totals.values()) == 9)
            check("nine_distinct_qualified_native_tools", sum(1 for c in totals.values() if c) == 9)
            result.update({"upstreams": len(workers), "catalog_tools": len(discovered),
                           "unique_schema_hashes": len(set(schema_hashes)),
                           "saved_fixture_belts": len(registry["belts"]),
                           "reference_oracle_cases": 3840, "reference_allow": oracle_count,
                           "real_native_effects": sum(totals.values()),
                           "effect_counts": totals,
                           "selection_after_restart": state,
                           "service_pids_distinct": True,
                           "native_policy": "pinned Agentgateway JWT/CEL",
                           "saved_belt_management": "external synthetic fixture"})
            result["pass"] = True
    except Exception as exc:
        result["failure_class"] = type(exc).__name__
        if isinstance(exc, AssertionError) and exc.args:
            result["failed_check"] = str(exc.args[0])[:140]
    finally:
        os.chdir(original_cwd)
        (out / "receipt.json").write_text(json.dumps(result, sort_keys=True, indent=2) + "\n")
        print("G1_NATIVE_RECEIPT", json.dumps({
            "pass": result["pass"], "checks": len(checks),
            "upstreams": result.get("upstreams"), "tools": result.get("catalog_tools"),
            "real_native_effects": result.get("real_native_effects"),
            "failed_check": result.get("failed_check"),
            "failure_class": result.get("failure_class")}, sort_keys=True), flush=True)
    if not result["pass"]:
        return 1
    cards = []
    for label, item in products.items():
        cards.append('<article><h2>' + html.escape(label.title()) +
                     ' belt</h2><p>Principal ' + html.escape(item["principal"]) +
                     ' · ' + str(len(item["tools"])) + ' actual native tool calls · total <b>' +
                     str(item["total"]) + '</b></p><img src="' + item["svg"] +
                     '" alt="Synthetic results bar chart"><p><a href="' + label +
                     '.csv">CSV</a> · <a href="' + label + '.json">JSON</a></p></article>')
    (out / "index.html").write_text('<!doctype html><html lang="en"><meta charset="utf-8">' +
        '<meta name="viewport" content="width=device-width,initial-scale=1">' +
        '<title>Tool Belt G1 synthetic workload qualification</title>' +
        '<style>body{background:#edf3f7;color:#19354b;font:16px Arial;margin:0}main{max-width:1160px;margin:auto;padding:36px}h1{font-size:34px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(320px,1fr));gap:18px}article{background:white;border:1px solid #cad9e5;border-radius:12px;padding:24px}img{width:100%}a{color:#0a668b}</style>' +
        '<main><h1>Tool Belt — G1 12 / 60 / 3</h1><p>12 live synthetic MCP upstream processes · 60 distinct tools · 3 saved fixture belts. ' +
        '9 real authorized native Agentgateway tool calls, zero forbidden upstream effects in sampled negative probes.</p>' +
        '<p><b>Boundary:</b> the registry and switch are a synthetic fixture manager, not a production Tool Belt. ' +
        'Native JWT/CEL enforcement was exercised, with generated public data and identities only.</p>' +
        '<section class="grid">' + ''.join(cards) + '</section>' +
        '<p><a href="receipt.json">Machine-readable execution receipt</a></p></main></html>')
    return 0

if __name__ == "__main__":
    sys.exit(main())
