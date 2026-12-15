#!/usr/bin/env python3
"""Public-synthetic R53B: composed native Agentgateway auth, NOT full G2.

Composition of two previously executed public screens, no new data plane:
  * R52 (PR #102): native JWT/CEL plus per-target backendAuth file keys
    gating two protected synthetic MCP workers.
  * C41 (PR #100): separate HTTP extAuthz sidecar authenticated by its own
    gateway file key, committing a full-sync SQLite intent before 2xx.

The oracle distinguishes policy denial, authorizer/storage outage (5xx),
and backend failure (committed intent without effect). It makes no
exactly-once claim: the intent hash is the C41 whole-request hash, whose
replay/idempotency defect is already recorded (C45) and not re-qualified
here; every gateway call below uses a distinct JSON-RPC id.
Disposable credential files live outside the evidence directory; only fixed
observations and digests are retained.
"""
import argparse
import contextlib
import hashlib
import hmac
import http.client
import importlib.util
import json
import multiprocessing
import os
import re
import pathlib
import secrets
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SCHEMA = "toolbelt-r53b-native-composed-auth/v1"
IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
G1_BLOB = "afc5223b81a43197544630dd5c96600edcdf8176"
NETWORK = "toolbelt-r53b-native-composed-auth-net"
CONTAINER = "toolbelt-r53b-native-composed-auth"
TARGETS = {"research": ("alpha", "search"), "operations": ("beta", "write")}
LIMITATIONS = [
    "Synthetic fixture credentials, JWT claims, issuer and two MCP workers only",
    "Static bearer file keys over plain HTTP: TLS/mTLS, replay, rotation untested",
    "Intent hash is C41 whole-request hash; C45 replay defect not re-qualified, no exactly-once claim",
    "SQLite full-sync fixture is not qualified production durable storage or provider-native audit",
    "Direct ingress reachable within disposable runner; network isolation not qualified",
    "No real principal/workset, durable recovery, production host, tenant or G6 selection",
]


def canonical(obj):
    return json.dumps(obj, sort_keys=True, separators=(",", ":")).encode()


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def git_blob(raw):
    return hashlib.sha1(("blob %d\0" % len(raw)).encode() + raw).hexdigest()


def replace_once(source, old, new):
    if source.count(old) != 1:
        raise AssertionError("donor_patch_anchor_unique")
    return source.replace(old, new)


# --- R52 donor: protected worker patch (verbatim mechanism) ---
def protected_source(raw):
    if git_blob(raw) != G1_BLOB:
        raise AssertionError("pinned_worker_blob")
    source = raw.decode("utf-8")
    source = replace_once(source, "import hashlib\n", "import hashlib\nimport hmac\n")
    source = replace_once(source, "def worker(service, address, log_file, pipe):",
                          "def worker(service, address, log_file, pipe, backend_key):")
    old = """            try:
                n = int(self.headers.get("Content-Length", "0"))"""
    new = """            values = self.headers.get_all("Authorization", [])
            valid = False
            if len(values) == 1:
                try:
                    valid = hmac.compare_digest(values[0].encode("ascii"),
                                                ("Bearer " + backend_key).encode("ascii"))
                except UnicodeEncodeError:
                    pass
            if not valid:
                self.respond({"error": "backend_identity_required"}, code=401)
                return
            try:
                n = int(self.headers.get("Content-Length", "0"))"""
    return replace_once(source, old, new).encode("utf-8")


def start_worker(g1, ctx, service, address, root, key, stack):
    a, b = ctx.Pipe(False)
    logfile = root / ("effects-" + service + ".jsonl")
    proc = ctx.Process(target=g1.worker, args=(service, address, str(logfile), b, key), daemon=True)
    proc.start()
    b.close()

    def retire():
        if proc.is_alive():
            proc.terminate()
        proc.join(5)
        if proc.is_alive():
            proc.kill()
            proc.join(5)
        if proc.is_alive():
            raise AssertionError("worker_retired")

    stack.callback(retire)
    try:
        if not a.poll(8):
            raise AssertionError("worker_start")
        port = a.recv()
    finally:
        a.close()
    if not port or proc.exitcode is not None:
        raise AssertionError("worker_start")
    return port, logfile, proc


def attach_backend_auth(config, address, ports):
    for service, port in ports.items():
        anchor = "              host: http://%s:%d/mcp\n" % (address, port)
        config = replace_once(config, anchor, anchor + "\n".join([
            "            policies:",
            "              backendAuth:",
            "                key:",
            "                  value:",
            "                    file: /keys/backend-" + service, "",
        ]))
    return config


# --- C41 donor: extAuthz sidecar + committed SQLite intent ---
def db_open(path):
    c = sqlite3.connect(path, timeout=3)
    c.execute("PRAGMA journal_mode=DELETE")
    c.execute("PRAGMA synchronous=FULL")
    c.execute("PRAGMA busy_timeout=2000")
    return c


def db_count(path):
    with db_open(path) as c:
        return int(c.execute("SELECT COUNT(*) FROM intents").fetchone()[0])


def authorizer(bind, port, db_path, key, auth_stats):
    expected = "Bearer " + key

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def do_POST(self):
            if self.path != "/admit":
                self.send_error(404)
                return
            supplied = self.headers.get("Authorization", "")
            if not hmac.compare_digest(supplied, expected):
                auth_stats["wrong" if supplied else "missing"] += 1
                self.send_error(401)
                return
            auth_stats["accepted"] += 1
            try:
                size = int(self.headers.get("Content-Length", "0"))
                if not 0 < size <= 8192:
                    self.send_error(413)
                    return
                request = json.loads(self.rfile.read(size))
                if not isinstance(request, dict):
                    self.send_error(403)
                    return
                method = request.get("method")
                if method not in ("initialize", "tools/list", "tools/call",
                                  "notifications/initialized", "ping"):
                    self.send_error(403)
                    return
                if method == "tools/call":
                    params = request.get("params")
                    if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                        self.send_error(403)
                        return
                    digest = sha(canonical(request))
                    with db_open(db_path) as c:
                        # Commit completes before 2xx reaches the gateway.
                        c.execute(
                            "INSERT INTO intents(request_sha256,tool_sha256) VALUES (?,?)",
                            (digest, sha(params["name"].encode())))
                        c.commit()
                self.send_response(204)
                self.send_header("Content-Length", "0")
                self.end_headers()
            except (sqlite3.DatabaseError, ValueError, UnicodeError, KeyError):
                self.send_error(503)
            except (BrokenPipeError, ConnectionResetError):
                pass

    server = ThreadingHTTPServer((bind, port), Handler)
    server.daemon_threads = True
    return server


def mutate_fault(path, enabled):
    with db_open(path) as c:
        if enabled:
            c.execute("""CREATE TRIGGER deny_intent BEFORE INSERT ON intents
                         BEGIN SELECT RAISE(FAIL,'SYNTHETIC_R53B_WRITE_FAULT'); END;""")
        else:
            c.execute("DROP TRIGGER deny_intent")
        c.commit()


def attach_extauthz(config, address, port):
    anchor = "        mcpAuthorization:"
    ext = "\n".join([
        "        extAuthz:",
        "          host: " + address + ":" + str(port),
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
        "              path: '\"/admit\"'",
        "",
    ])
    return replace_once(config, anchor, ext + anchor)


# --- Shared observation helpers (R52) ---
def direct_call(address, port, target, tool, values):
    body = canonical({"jsonrpc": "2.0", "id": 801, "method": "tools/call",
                      "params": {"name": tool, "arguments": {"nonce": target + ":" + tool}}})
    conn = http.client.HTTPConnection(address, port, timeout=5)
    try:
        conn.putrequest("POST", "/mcp")
        conn.putheader("Content-Type", "application/json")
        conn.putheader("Accept", "application/json")
        conn.putheader("Content-Length", str(len(body)))
        for value in values:
            conn.putheader("Authorization", value)
        conn.endheaders(body)
        with conn.getresponse() as response:
            return response.status, json.loads(response.read())
    finally:
        conn.close()


def valid_result(code, payload, target, tool):
    if code != 200 or not isinstance(payload, dict) or "error" in payload:
        return False
    result = payload.get("result", {})
    if result.get("isError") is not False:
        return False
    try:
        value = json.loads(result["content"][0]["text"])
        expected = 1 + (int(sha((target + ":" + tool).encode())[:8], 16) % 97)
        return value == {"service": target, "tool": tool, "value": expected}
    except (ValueError, KeyError, TypeError, IndexError):
        return False


def explicit_denial(code, payload):
    """Policy/auth refusal only; 5xx and transport failure are NOT denial."""
    if code in (401, 403):
        return True
    if not isinstance(payload, dict):
        return False
    if code in (400, 404):
        return "error" in payload
    if code == 200:
        return "error" in payload or payload.get("result", {}).get("isError") is True
    return False


def vector_delta(before, after, target, expected):
    return all(after[k] - before[k] == (expected if k == target else 0) for k in before)

_SAFE_NAME = re.compile(r"^[a-z0-9_]{1,80}$")
_SAFE_CLASS = re.compile(r"^[A-Za-z]{1,40}$")
_SAFE_LIMITATION = re.compile(r"^[A-Za-z0-9 ,;:/().\-]{1,256}$")
_HEX = {40: re.compile(r"^[a-f0-9]{40}$"), 64: re.compile(r"^[a-f0-9]{64}$")}


def _bounded_int(value, lo, hi):
    return value if type(value) is int and lo <= value <= hi else None


def _safe_effects(value):
    if not isinstance(value, dict):
        return None
    out = {k: _bounded_int(value.get(k), 0, 100) for k in TARGETS}
    return out if all(v is not None for v in out.values()) else None


def sanitized_failure_projection(receipt):
    """Allowlist-only RED evidence; never echoes raw receipt/log content."""
    receipt = receipt if isinstance(receipt, dict) else {}
    checks = [{"name": c["name"], "pass": c["pass"]}
              for c in receipt.get("checks", [])
              if isinstance(c, dict) and isinstance(c.get("name"), str)
              and _SAFE_NAME.match(c["name"]) and type(c.get("pass")) is bool][:200]
    cases = []
    for v in receipt.get("cases", [])[:100]:
        if not isinstance(v, dict):
            continue
        row = {"name": v.get("name"), "target": v.get("target"),
               "http_status": _bounded_int(v.get("http_status"), 0, 599),
               "classification": v.get("classification"),
               "effects_before": _safe_effects(v.get("effects_before")),
               "effects_after": _safe_effects(v.get("effects_after")),
               "intents_before": _bounded_int(v.get("intents_before"), 0, 100),
               "intents_after": _bounded_int(v.get("intents_after"), 0, 100)}
        if (isinstance(row["name"], str) and _SAFE_NAME.match(row["name"])
                and row["target"] in TARGETS
                and isinstance(row["classification"], str)
                and _SAFE_NAME.match(row["classification"])
                and all(row[k] is not None for k in row if k not in
                        ("name", "target", "classification"))):
            cases.append(row)
    limitations = [x for x in receipt.get("limitations", [])
                   if isinstance(x, str) and _SAFE_LIMITATION.match(x)][:10]
    def safe_name(key):
        v = receipt.get(key)
        return v if isinstance(v, str) and _SAFE_NAME.match(v) else "unknown"
    def safe_hex(key, length):
        v = receipt.get(key)
        return v if isinstance(v, str) and _HEX[length].match(v) else None
    failure_class = receipt.get("failure_class")
    return {"schema": SCHEMA,
            "arch": receipt.get("arch") if receipt.get("arch") in ("x64", "arm64") else "unknown",
            "pass": False, "g2_full_acceptance": False,
            "exactly_once_claimed": False, "gateway_image": IMAGE,
            "failed_check": safe_name("failed_check"), "phase": safe_name("phase"),
            "failure_class": (failure_class if isinstance(failure_class, str)
                              and _SAFE_CLASS.match(failure_class) else "unknown"),
            "checks": checks, "checks_count": len(checks),
            "checks_passed": sum(c["pass"] for c in checks), "cases": cases,
            "effects": _safe_effects(receipt.get("effects")) or {k: 0 for k in TARGETS},
            "committed_intents": _bounded_int(receipt.get("committed_intents"), 0, 100) or 0,
            "scoped_retirement": receipt.get("scoped_retirement") is True,
            "limitations": limitations or list(LIMITATIONS),
            "donor_worker_blob": safe_hex("donor_worker_blob", 40),
            "protected_worker_sha256": safe_hex("protected_worker_sha256", 64),
            "gateway_config_sha256": safe_hex("gateway_config_sha256", 64)}


def write_failure_projection(out, receipt):
    path = out / "failure-projection.json"
    path.write_text(json.dumps(sanitized_failure_projection(receipt),
                               sort_keys=True, indent=2) + "\n")
    return path


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--donor", required=True, type=pathlib.Path)
    parser.add_argument("--g1", required=True, type=pathlib.Path)
    parser.add_argument("--oracle", required=True, type=pathlib.Path)
    parser.add_argument("--arch", choices=("x64", "arm64"), required=True)
    parser.add_argument("--out", required=True, type=pathlib.Path)
    a = parser.parse_args()
    donor, g1path, oraclepath, out = (x.resolve() for x in (a.donor, a.g1, a.oracle, a.out))
    out.mkdir(parents=True, exist_ok=True)
    checks, cases = [], []
    receipt = {"schema": SCHEMA, "arch": a.arch, "pass": False, "checks": checks,
               "g2_full_acceptance": False, "exactly_once_claimed": False,
               "gateway_image": IMAGE, "cases": cases, "effects": {},
               "committed_intents": 0, "scoped_retirement": False,
               "limitations": LIMITATIONS}
    phase = "prepare_donors"

    def check(name, condition):
        okay = bool(condition)
        checks.append({"name": name, "pass": okay})
        if not okay:
            raise AssertionError(name)

    cwd = pathlib.Path.cwd()
    workers = {}
    created_network = False
    owned_container_scope = False
    gateway = None
    try:
        workerfile = g1path / "experiments/g1-twelve-upstream/run.py"
        raw = workerfile.read_bytes()
        receipt["donor_worker_blob"] = git_blob(raw)
        check("pinned_worker_blob", receipt["donor_worker_blob"] == G1_BLOB)
        patched = protected_source(raw)
        receipt["protected_worker_sha256"] = sha(patched)
        spec = importlib.util.spec_from_file_location("public_g1", workerfile)
        g1 = importlib.util.module_from_spec(spec)
        exec(compile(patched, str(workerfile), "exec"), g1.__dict__)
        sys.path.insert(0, str(donor / "experiments/mcp-toolbelt-timeline"))
        import qualify as gateway
        sys.path.insert(0, str(oraclepath / "experiments/mcp-toolbelt-bakeoff"))
        import qualification_oracle as oracle
        check("pinned_gateway_image", gateway.IMAGE == IMAGE)
        for service, (subject, tool) in TARGETS.items():
            check("oracle_allow_" + service,
                  oracle.evaluate("agent:" + subject, service, service + "." + tool, service))
            other = "beta" if subject == "alpha" else "alpha"
            check("oracle_cross_deny_" + service,
                  not oracle.evaluate("agent:" + other, service, service + "." + tool, service))

        with tempfile.TemporaryDirectory(prefix="toolbelt-r53b-") as tmp, contextlib.ExitStack() as stack:
            root = pathlib.Path(tmp)
            os.chdir(root)
            stack.callback(os.chdir, cwd)
            phase = "allocate_ephemeral_network"
            check("container_name_initially_absent", not gateway.docker(
                "ps", "-aq", "--filter", "name=^/" + CONTAINER + "$", capture=True).stdout.strip())
            check("network_name_initially_absent", not gateway.docker(
                "network", "ls", "-q", "--filter", "name=^" + NETWORK + "$", capture=True).stdout.strip())
            gateway.docker("network", "create", NETWORK)
            created_network = True
            stack.callback(gateway.docker, "network", "rm", NETWORK, check=False)
            address = gateway.docker("network", "inspect", "-f",
                                     "{{(index .IPAM.Config 0).Gateway}}",
                                     NETWORK, capture=True).stdout.strip()

            phase = "start_workers_and_authorizer"
            keys = {s: secrets.token_urlsafe(36) for s in TARGETS}
            auth_key = secrets.token_urlsafe(36)
            check("distinct_generated_credentials",
                  len(set(keys.values()) | {auth_key}) == 3)
            for service, key in keys.items():
                keyfile = root / ("backend-" + service)
                keyfile.write_text(key, encoding="ascii")
                keyfile.chmod(0o644)
            authfile = root / "extauthz-key"
            authfile.write_text(auth_key, encoding="ascii")
            authfile.chmod(0o644)
            ctx = multiprocessing.get_context("fork")
            for s in TARGETS:
                workers[s] = start_worker(g1, ctx, s, address, root, keys[s], stack)
            ports = {s: w[0] for s, w in workers.items()}
            logs = {s: w[1] for s, w in workers.items()}
            effects = lambda: g1.receipt_counts(logs)
            receipt["effects"] = effects()
            check("two_distinct_live_worker_processes",
                  len({w[2].pid for w in workers.values()}) == 2 and
                  all(w[2].is_alive() for w in workers.values()))

            db_path = root / "intents.db"
            with db_open(db_path) as c:
                c.execute("""CREATE TABLE intents (
                    request_sha256 TEXT PRIMARY KEY NOT NULL,
                    tool_sha256 TEXT NOT NULL,
                    admitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)""")
            auth_stats = {"accepted": 0, "wrong": 0, "missing": 0}
            service = authorizer(address, 0, db_path, auth_key, auth_stats)
            auth_port = service.server_address[1]
            thread = threading.Thread(target=service.serve_forever, daemon=True)
            thread.start()
            service_state = {"server": service, "thread": thread}

            def stop_service():
                srv, thr = service_state["server"], service_state["thread"]
                if thr.is_alive():
                    srv.shutdown()
                    thr.join(timeout=3)
                srv.server_close()

            stack.callback(stop_service)
            check("native_extauthz_http_listener_started", thread.is_alive() and auth_port > 0)

            subprocess.run([sys.executable, str(donor / "experiments/mcp-jwt-authz/make_issuer.py")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            (root / "jwks.json").chmod(0o644)
            tokens = {x: (root / ("token-" + x + ".txt")).read_text()
                      for x in ("alpha", "beta", "revoked")}

            def record(name, target, status, classification, before, after, intents_before):
                row = {"name": name, "target": target, "http_status": status,
                       "classification": classification,
                       "effects_before": before, "effects_after": after,
                       "intents_before": intents_before,
                       "intents_after": db_count(db_path)}
                cases.append(row)
                receipt["effects"] = after
                receipt["committed_intents"] = row["intents_after"]
                return row

            phase = "direct_ingress_negatives"
            for target, (subject, tool) in TARGETS.items():
                other = next(s for s in TARGETS if s != target)
                own = "Bearer " + keys[target]
                wrong = "Bearer wrong-backend-key"
                for name, headers in (
                    ("missing", []), ("wrong", [wrong]),
                    ("cross_target", ["Bearer " + keys[other]]),
                    ("caller_jwt", ["Bearer " + tokens[subject]]),
                    ("duplicate_valid_first", [own, wrong]),
                    ("duplicate_valid_last", [wrong, own]),
                    ("nonascii", [b"Bearer \xff"]),
                ):
                    before, ib = effects(), db_count(db_path)
                    status, response = direct_call(address, ports[target], target, tool, headers)
                    after = effects()
                    row = record("direct_" + target + "_" + name, target, status,
                                 "denied" if status == 401 else "unexpected",
                                 before, after, ib)
                    check("direct_" + target + "_" + name,
                          status == 401 and response == {"error": "backend_identity_required"}
                          and vector_delta(before, after, target, 0)
                          and row["intents_after"] == ib)

            phase = "direct_sidecar_negatives"
            def raw_sidecar_probe(header=None):
                req = urllib.request.Request(
                    "http://" + address + ":" + str(auth_port) + "/admit",
                    data=canonical({"jsonrpc": "2.0", "id": 988, "method": "tools/call",
                                    "params": {"name": "research_search",
                                               "arguments": {"nonce": "research:search"}}}),
                    headers={"Content-Type": "application/json"} |
                            ({"Authorization": header} if header else {}), method="POST")
                try:
                    with urllib.request.urlopen(req, timeout=4) as response:
                        return response.status
                except urllib.error.HTTPError as error:
                    return error.code

            for name, header in (("missing", None), ("wrong", "Bearer wrong-gateway-key"),
                                 ("user_jwt", "Bearer " + tokens["alpha"])):
                before, ib = effects(), db_count(db_path)
                status = raw_sidecar_probe(header)
                row = record("sidecar_" + name, "research", status,
                             "denied" if status == 401 else "unexpected",
                             before, effects(), ib)
                check("sidecar_" + name + "_denied_zero_intents",
                      status == 401 and row["intents_after"] == ib
                      and vector_delta(before, row["effects_after"], "research", 0))

            phase = "configure_composed_auth"
            config, allowed = g1.create_config(address, ports, oracle,
                                               {"alpha": "research", "beta": "operations"})
            config = attach_backend_auth(config, address, ports)
            config = attach_extauthz(config, address, auth_port)
            check("composed_policy_entries",
                  config.count("        extAuthz:") == 1
                  and config.count("\n              backendAuth:") == 2
                  and config.count("\n            backendAuth:") == 1
                  and all(config.count("file: /keys/backend-" + s) == 1 for s in TARGETS)
                  and config.count("file: /keys/extauthz-key") == 1)
            (root / "config.yaml").write_text(config)
            (root / "config.yaml").chmod(0o644)
            receipt["gateway_config_sha256"] = sha(config.encode())
            mounts = ["--mount", "type=bind,source=" + str(root / "config.yaml") + ",target=/config.yaml,readonly",
                      "--mount", "type=bind,source=" + str(root / "jwks.json") + ",target=/keys/jwks.json,readonly",
                      "--mount", "type=bind,source=" + str(authfile) + ",target=/keys/extauthz-key,readonly"]
            for service in TARGETS:
                mounts += ["--mount", "type=bind,source=" + str(root / ("backend-" + service)) +
                           ",target=/keys/backend-" + service + ",readonly"]
            phase = "gateway_startup_failed"
            owned_container_scope = True
            stack.callback(gateway.docker, "rm", "-f", CONTAINER, check=False)
            instance = gateway.docker("run", "-d", "--pull", "never", "--name", CONTAINER,
                                      "--network", NETWORK, "-p", "127.0.0.1:39200:39200",
                                      *mounts, IMAGE, "-f", "/config.yaml", capture=True).stdout.strip()
            check("native_gateway_container_started", bool(instance))
            reachable = False
            for _ in range(48):
                try:
                    urllib.request.urlopen("http://127.0.0.1:39200/mcp", timeout=1).close()
                    reachable = True
                    break
                except urllib.error.HTTPError:
                    reachable = True
                    break
                except (urllib.error.URLError, OSError):
                    time.sleep(.25)
            check("native_gateway_listener_ready", reachable)

            phase = "native_jwt_and_catalog"
            sessions = {}
            for subject in ("alpha", "beta", "revoked"):
                status, _, sess = gateway.initialize(tokens[subject])
                check("native_initialize_" + subject, status == 200 and bool(sess))
                sessions[subject] = sess
                status, catalog = gateway.discover(tokens[subject], sess)
                expected = sorted(t.replace(".", "_", 1) for t in allowed.get(subject, [])
                                  if t.split(".", 1)[0] in TARGETS)
                check("native_discover_" + subject,
                      status == 200 and sorted(x["name"] for x in catalog) == expected)

            phase = "native_gateway_cases"
            def invoke(name, subject, target, expect_class, ident, anonymous=False):
                """expect_class: allowed | denied | outage | backend_failure"""
                _, tool = TARGETS[target]
                before, ib = effects(), db_count(db_path)
                try:
                    status, payload, _ = gateway.client.call(
                        "tools/call", ident, None if anonymous else tokens[subject],
                        sessions[subject],
                        {"name": target + "_" + tool,
                         "arguments": {"nonce": target + ":" + tool}})
                except (OSError, ValueError, RuntimeError):
                    status, payload = None, {"error": "transport_refusal"}
                after = effects()
                if valid_result(status, payload, target, tool):
                    classification = "allowed"
                elif status is None or (isinstance(status, int) and status >= 500):
                    classification = "outage"
                elif explicit_denial(status, payload):
                    classification = "denied"
                else:
                    classification = "unexpected"
                if expect_class == "backend_failure":
                    # Intent committed, no effect, not allowed: distinct class.
                    classification = ("backend_failure"
                                      if classification in ("outage", "denied", "unexpected")
                                      and db_count(db_path) == ib + 1
                                      and vector_delta(before, after, target, 0)
                                      else classification)
                row = record(name, target, status if status is not None else 0,
                             classification, before, after, ib)
                want_effect = 1 if expect_class == "allowed" else 0
                want_intent = 1 if expect_class in ("allowed", "backend_failure") else 0
                check(name, classification == expect_class
                      and vector_delta(before, after, target, want_effect)
                      and row["intents_after"] - ib == want_intent)
                return row

            invoke("allow_research", "alpha", "research", "allowed", 1101)
            invoke("allow_operations", "beta", "operations", "allowed", 1102)
            invoke("deny_alpha_operations", "alpha", "operations", "denied", 1103)
            invoke("deny_beta_research", "beta", "research", "denied", 1104)
            invoke("deny_missing_principal", "alpha", "research", "denied", 1105, anonymous=True)
            invoke("deny_revoked", "revoked", "research", "denied", 1106)

            phase = "storage_fault_and_recovery"
            mutate_fault(db_path, True)
            with db_open(db_path) as c:
                try:
                    c.execute("INSERT INTO intents(request_sha256,tool_sha256) VALUES ('canary','canary')")
                    sql_reject = False
                    c.rollback()
                except sqlite3.IntegrityError:
                    sql_reject = True
            check("actual_sqlite_insert_failure_verified", sql_reject)
            invoke("storage_fault_outage", "alpha", "research", "outage", 1107)
            mutate_fault(db_path, False)
            invoke("storage_recovery_allow", "alpha", "research", "allowed", 1108)

            phase = "authorizer_outage_and_recovery"
            stop_service()
            invoke("authorizer_down_outage", "alpha", "research", "outage", 1109)
            service = authorizer(address, auth_port, db_path, auth_key, auth_stats)
            thread = threading.Thread(target=service.serve_forever, daemon=True)
            thread.start()
            service_state["server"], service_state["thread"] = service, thread
            check("authorizer_restarted_same_port", thread.is_alive())
            invoke("authorizer_recovery_allow", "beta", "operations", "allowed", 1110)

            phase = "backend_failure_intent_without_effect"
            proc = workers["operations"][2]
            proc.terminate()
            proc.join(5)
            if proc.is_alive():
                proc.kill()
                proc.join(5)
            check("operations_worker_stopped_for_backend_failure", not proc.is_alive())
            invoke("backend_failure_operations", "beta", "operations",
                   "backend_failure", 1111)

            check("exact_final_effects", effects() == {"research": 2, "operations": 2})
            check("exact_committed_intents", db_count(db_path) == 5)
            receipt["gateway_authn_call_stats"] = dict(auth_stats)
            check("gateway_identity_accepted_by_authorizer",
                  auth_stats["accepted"] >= 2 and auth_stats["wrong"] >= 1
                  and auth_stats["missing"] >= 1)
            phase = "scoped_retirement"
        check("native_gateway_retired", not gateway.docker(
            "ps", "-aq", "--filter", "name=^/" + CONTAINER + "$", capture=True).stdout.strip())
        check("native_network_retired", not gateway.docker(
            "network", "ls", "-q", "--filter", "name=^" + NETWORK + "$", capture=True).stdout.strip())
        check("worker_processes_retired", all(not w[2].is_alive() for w in workers.values()))
        receipt["scoped_retirement"] = True
        receipt["pass"] = True
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        receipt["phase"] = phase
        receipt["failed_check"] = (checks[-1]["name"] if checks and not checks[-1]["pass"]
                                   else phase)
        if gateway is not None and created_network:
            try:
                gateway_gone = not owned_container_scope or not gateway.docker(
                    "ps", "-aq", "--filter", "name=^/" + CONTAINER + "$", capture=True).stdout.strip()
                network_gone = not gateway.docker(
                    "network", "ls", "-q", "--filter", "name=^" + NETWORK + "$", capture=True).stdout.strip()
                receipt["scoped_retirement"] = bool(
                    gateway_gone and network_gone
                    and all(not w[2].is_alive() for w in workers.values()))
            except Exception:
                receipt["scoped_retirement"] = False
    finally:
        os.chdir(cwd)
        receipt["checks_count"] = len(checks)
        receipt["checks_passed"] = sum(x["pass"] for x in checks)
        (out / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        if not receipt["pass"]:
            # Sanitized RED evidence, written in finally so an assert death
            # in check() still leaves an uploadable projection. The raw
            # receipt/log stay in the work dir and are never uploaded.
            try:
                write_failure_projection(out, receipt)
            except Exception:
                pass
        print("R53B_NATIVE_COMPOSED_AUTH", json.dumps({
            "arch": a.arch, "pass": receipt["pass"], "checks_count": len(checks),
            "checks_passed": receipt["checks_passed"],
            "failed_check": receipt.get("failed_check"),
            "scoped_retirement": receipt["scoped_retirement"]}, sort_keys=True), flush=True)
    return 0 if receipt["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
