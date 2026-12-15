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

def render_svg(summary):
    """Bounded horizontal SVG chart with readable qualified MCP tool identities."""
    peak = max(1, max(summary["values"]))
    bars = []
    for i, (name, value) in enumerate(zip(summary["periods"], summary["values"])):
        y = 87 + i * 58
        width = round(238 * value / peak)
        bars.append(
            f'<text x="24" y="{y+17}" fill="#173449" font-family="Arial,sans-serif" '
            f'font-size="14">{html.escape(name)}</text>'
            f'<rect x="202" y="{y}" width="238" height="24" rx="6" fill="#dfeaf1"/>'
            f'<rect x="202" y="{y}" width="{width}" height="24" rx="6" fill="#277f9c"/>'
            f'<text x="457" y="{y+17}" fill="#173449" font-family="Arial,sans-serif" '
            f'font-size="14" font-weight="bold">{value}</text>'
        )
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="520" height="310" '
        'viewBox="0 0 520 310" role="img" aria-label="'
        + html.escape(summary["title"]) + '">'
        '<rect width="520" height="310" rx="14" fill="#f3f7fa"/>'
        '<text x="24" y="41" fill="#173449" font-family="Arial,sans-serif" '
        'font-size="21" font-weight="bold">'
        + html.escape(summary["title"]) + '</text>'
        + "".join(bars)
        + f'<text x="24" y="284" fill="#405769" font-family="Arial,sans-serif" '
          f'font-size="16">Total {summary["total"]} · Peak {summary["peak"]} · '
          f'Mean {summary["mean"]:.2f}</text></svg>'
    )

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
                raw = render_svg(summary).encode()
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
        summary = json.loads((out / (label + ".json")).read_text())
        rows = []
        for tool, value in zip(summary["periods"], summary["values"]):
            width = round(100 * value / max(1, summary["peak"]))
            rows.append(
                '<div class="bar-row"><span class="tool">' + html.escape(tool) +
                '</span><div class="track"><div class="fill" style="width:' + str(width) +
                '%"></div></div><b>' + str(value) + '</b></div>'
            )
        cards.append(
            '<article><p class="eyebrow">' + html.escape(item["principal"].upper()) +
            ' · ' + html.escape(label.upper()) + ' BELT</p><h2>' +
            html.escape(label.title()) + '</h2><p class="description">Three real native MCP tool calls</p>' +
            '<p class="total">' + str(summary["total"]) +
            '<span> aggregate synthetic units</span></p><div class="bar-rows">' +
            "".join(rows) + '</div><div class="card-footer">' +
            '<a href="' + item["svg"] + '">Open SVG</a><a href="' +
            label + '.csv">CSV</a><a href="' + label +
            '.json">JSON</a></div></article>'
        )
    style = (
        '<style>'
        '*{box-sizing:border-box}body{background:#edf3f7;color:#19354b;font:16px Arial,sans-serif;margin:0}'
        'main{max-width:1280px;margin:auto;padding:45px 36px}'
        '.eyebrow{font-size:12px;letter-spacing:1.6px;font-weight:700;color:#24728c;margin:0 0 15px}'
        'h1{font-size:39px;margin:0 0 15px;letter-spacing:-.8px}h2{font-size:27px;margin:0 0 10px}'
        '.lead{font-size:17px;color:#425d70;line-height:1.6;max-width:900px}'
        '.metrics{display:flex;flex-wrap:wrap;gap:14px;margin:28px 0}'
        '.stat{background:white;border:1px solid #d3e2e8;border-radius:12px;padding:17px 24px;min-width:180px}'
        '.stat strong{font-size:31px;display:block}.stat span{color:#5d7282;font-size:13px}'
        '.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(345px,1fr));gap:20px;margin-top:25px}'
        'article{background:white;border:1px solid #cbdce6;border-radius:14px;padding:27px;box-shadow:0 4px 14px #253c4911}'
        '.description{color:#647b8a;font-size:14px;margin:0}.total{font-size:34px;font-weight:700;margin:18px 0 25px}'
        '.total span{font-size:12px;font-weight:400;color:#647b8a}'
        '.bar-rows{display:grid;gap:19px}.bar-row{display:grid;grid-template-columns:138px 1fr 30px;gap:8px;align-items:center}'
        '.tool{font-size:12px;font-weight:600;white-space:nowrap;letter-spacing:-.25px}'
        '.track{height:20px;border-radius:5px;background:#e6eff4;overflow:hidden}'
        '.fill{height:100%;background:#277f9c;border-radius:5px}'
        '.bar-row b{font-size:13px;text-align:right}.card-footer{display:flex;gap:24px;margin-top:30px}'
        '.card-footer a{color:#146a8e;text-decoration:none;font-size:13px;font-weight:700}'
        '.note{color:#506a79;font-size:14px;line-height:1.6;margin-top:24px;max-width:980px}'
        'a{color:#146a8e}@media(max-width:600px){main{padding:28px 15px}.grid{grid-template-columns:1fr}'
        '.bar-row{grid-template-columns:128px 1fr 26px}.stat{min-width:125px}}'
        '</style>'
    )
    document = (
        '<!doctype html><html lang="en"><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        '<title>Tool Belt G1 synthetic workload qualification</title>' + style +
        '<main><p class="eyebrow">PUBLIC SYNTHETIC / NATIVE EXECUTION EVIDENCE</p>'
        '<h1>Tool Belt · G1 qualification</h1>'
        '<p class="lead">Three usable synthetic work products produced by real tool calls '
        'through the pinned native Agentgateway. Each card is backed by an independently '
        'verified CSV, JSON, and bounded SVG output.</p>'
        '<div class="metrics"><div class="stat"><strong>12</strong><span>Live MCP upstreams</span></div>'
        '<div class="stat"><strong>60</strong><span>Distinct MCP tools</span></div>'
        '<div class="stat"><strong>3</strong><span>Versioned fixture belts</span></div>'
        '<div class="stat"><strong>9</strong><span>Authorized native effects</span></div></div>'
        '<section class="grid">' + "".join(cards) + '</section>'
        '<p class="note"><strong>Qualification boundary:</strong> The saved-belt registry, '
        'atomic switch, and selection replay are synthetic fixture-manager behavior. '
        'JWT/CEL enforcement and actual tool calls were exercised in native Agentgateway. '
        'Generated identities and datasets only; no real user, tenant, protected admission, '
        'or production endpoint was exercised. Sampled forbidden calls had zero upstream effects.</p>'
        '<p class="note"><a href="receipt.json">Machine-readable execution receipt</a></p>'
        '</main></html>'
    )
    (out / "index.html").write_text(document)
    return 0

if __name__ == "__main__":
    sys.exit(main())
