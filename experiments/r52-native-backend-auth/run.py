#!/usr/bin/env python3
"""Public-synthetic R52: native per-target backend identity, NOT full G2 qualification.

Reuses the exact previously public G1 worker and JWT/CEL harness. A narrowly
scoped adaptation gates every POST before parsing the MCP request. Disposable
credential files live outside the evidence directory; only fixed observations
and digests are retained. The test makes no persistent or production changes.
"""
import argparse
import contextlib
import hashlib
import http.client
import importlib.util
import json
import multiprocessing
import os
import pathlib
import secrets
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

SCHEMA = "toolbelt-r52-native-backend-auth/v1"
IMAGE = "cr.agentgateway.dev/agentgateway@sha256:60216aafb03d37f94e952ff3d51d2f630a65b10ecaebdc0a864882f92610c45b"
G1_BLOB = "afc5223b81a43197544630dd5c96600edcdf8176"
NETWORK = "toolbelt-r52-native-backend-auth-net"
CONTAINER = "toolbelt-r52-native-backend-auth"
TARGETS = {"research": ("alpha", "search"), "operations": ("beta", "write")}
LIMITATIONS = [
    "Synthetic fixture credentials, JWT claims, issuer and two MCP workers only",
    "Target-specific static bearer on plain HTTP: TLS/mTLS, replay, rotation and compromise untested",
    "Direct ingress reachable within the disposable runner; network isolation is not qualified",
    "No actual workset/real caller, durable effect recovery, production host, tenant or G6 selection",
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


def protected_source(raw):
    """Deterministic narrow patch; no effect logic itself is changed."""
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


def direct_call(address, port, target, tool, values):
    """A raw direct HTTP request; duplicate headers are not collapsed by urllib.

    No transport error is treated as an authenticated denial.
    """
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
            status = response.status
            return status, json.loads(response.read())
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
    """A 5xx/transport failure is NOT an authenticated or policy refusal."""
    if code in (401, 403):
        return True
    if not isinstance(payload, dict):
        return False
    if code in (400, 404):
        return "error" in payload
    if code == 200:
        return "error" in payload or payload.get("result", {}).get("isError") is True
    return False


def effect_delta(before, after, target, expected):
    return all(after[k] - before[k] == (expected if k == target else 0) for k in before)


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
    checks, direct, direct_positives, gateway_cases = [], [], [], []
    receipt = {"schema": SCHEMA, "arch": a.arch, "pass": False, "checks": checks,
               "g2_full_acceptance": False, "gateway_image": IMAGE, "direct_negatives": direct,
               "direct_positives": direct_positives, "gateway_cases": gateway_cases,
               "effects": {}, "scoped_retirement": False,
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

        with tempfile.TemporaryDirectory(prefix="toolbelt-r52-") as tmp, contextlib.ExitStack() as stack:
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
            keys = {s: secrets.token_urlsafe(36) for s in TARGETS}
            check("distinct_generated_backend_credentials", len(set(keys.values())) == 2)
            for service, key in keys.items():
                keyfile = root / ("backend-" + service)
                keyfile.write_text(key, encoding="ascii")
                # Temporary parent mode 0700, container bind-mounted file read-only.
                keyfile.chmod(0o644)
            phase = "start_workers"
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
            subprocess.run([sys.executable, str(donor / "experiments/mcp-jwt-authz/make_issuer.py")],
                           check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15)
            (root / "jwks.json").chmod(0o644)
            tokens = {x: (root / ("token-" + x + ".txt")).read_text()
                      for x in ("alpha", "beta", "revoked")}

            phase = "direct_ingress_negatives"
            for target, (subject, tool) in TARGETS.items():
                other = next(s for s in TARGETS if s != target)
                own = "Bearer " + keys[target]
                wrong = "Bearer synthetic-wrong-key"
                for name, headers in (
                    ("missing", []), ("wrong", [wrong]),
                    ("cross_target", ["Bearer " + keys[other]]),
                    ("caller_jwt", ["Bearer " + tokens[subject]]),
                    ("duplicate_valid_first", [own, wrong]),
                    ("duplicate_valid_last", [wrong, own]),
                    ("nonascii", [b"Bearer \xff"]),
                ):
                    before = effects()
                    status, response = direct_call(address, ports[target], target, tool, headers)
                    after = effects()
                    direct.append({"name": name, "target": target, "http_status": status,
                                   "effect_delta": after[target] - before[target],
                                   "backend_error_exact": response == {"error": "backend_identity_required"},
                                   "effects_before": before, "effects_after": after})
                    receipt["effects"] = after
                    check("direct_" + target + "_" + name,
                          status == 401 and response == {"error": "backend_identity_required"} and
                          effect_delta(before, after, target, 0))
            phase = "direct_ingress_positive_controls"
            for target, (subject, tool) in TARGETS.items():
                own = "Bearer " + keys[target]
                before = effects()
                status, payload = direct_call(address, ports[target], target, tool, [own])
                after = effects()
                direct_positives.append({"name": "own_key", "target": target, "http_status": status,
                                         "effect_delta": after[target] - before[target],
                                         "result_valid": valid_result(status, payload, target, tool),
                                         "effects_before": before, "effects_after": after})
                receipt["effects"] = after
                check("direct_control_" + target, valid_result(status, payload, target, tool) and
                      effect_delta(before, after, target, 1))

            phase = "configure_target_backend_auth"
            config, allowed = g1.create_config(address, ports, oracle,
                                               {"alpha": "research", "beta": "operations"})
            config = attach_backend_auth(config, address, ports)
            check("two_distinct_target_backend_policy_entries",
                  config.count("              backendAuth:") == 2 and
                  all(config.count("file: /keys/backend-" + s) == 1 for s in TARGETS))
            (root / "config.yaml").write_text(config)
            (root / "config.yaml").chmod(0o644)
            receipt["gateway_config_sha256"] = sha(config.encode())
            mounts = ["--mount", "type=bind,source=" + str(root / "config.yaml") + ",target=/config.yaml,readonly",
                      "--mount", "type=bind,source=" + str(root / "jwks.json") + ",target=/keys/jwks.json,readonly"]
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
            for _ in range(40):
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
            def invoke(name, subject, target, expect, ident, anonymous=False):
                _, tool = TARGETS[target]
                before = effects()
                status, payload, _ = gateway.client.call(
                    "tools/call", ident, None if anonymous else tokens[subject], sessions[subject],
                    {"name": target + "_" + tool, "arguments": {"nonce": target + ":" + tool}})
                after = effects()
                allowed_result = valid_result(status, payload, target, tool)
                denied_result = (status in (401, 403) if anonymous else explicit_denial(status, payload))
                classification = "allowed" if allowed_result else "denied" if denied_result else "unexpected"
                gateway_cases.append({"name": name, "target": target, "http_status": status,
                                      "classification": classification,
                                      "rpc_error_present": isinstance(payload, dict) and "error" in payload,
                                      "tool_error": isinstance(payload, dict) and isinstance(payload.get("result"), dict) and payload["result"].get("isError") is True,
                                      "result_present": isinstance(payload, dict) and "result" in payload,
                                      "result_valid": allowed_result,
                                      "effect_delta": after[target] - before[target],
                                      "effects_before": before, "effects_after": after})
                receipt["effects"] = after
                check(name, (allowed_result if expect else denied_result) and
                      effect_delta(before, after, target, int(expect)))

            invoke("allow_research", "alpha", "research", True, 901)
            invoke("allow_operations", "beta", "operations", True, 902)
            invoke("deny_alpha_operations", "alpha", "operations", False, 903)
            invoke("deny_beta_research", "beta", "research", False, 904)
            invoke("deny_missing_principal", "alpha", "research", False, 905, anonymous=True)
            invoke("deny_revoked", "revoked", "research", False, 906)
            check("exact_four_authorized_effects", effects() == {"research": 2, "operations": 2})
            check("workers_alive_after_policy_observations", all(w[2].is_alive() for w in workers.values()))
            phase = "scoped_retirement"
        # Context-manager cleanup ran before independent absence observations.
        check("native_gateway_retired", not gateway.docker(
            "ps", "-aq", "--filter", "name=^/" + CONTAINER + "$", capture=True).stdout.strip())
        check("native_network_retired", not gateway.docker(
            "network", "ls", "-q", "--filter", "name=^" + NETWORK + "$", capture=True).stdout.strip())
        check("worker_processes_retired", all(not w[2].is_alive() for w in workers.values()))
        receipt["scoped_retirement"] = True
        receipt["pass"] = True
    except Exception as exc:
        # Never record exception text from Docker, urllib, credentials or other input.
        receipt["failure_class"] = type(exc).__name__
        receipt["failed_check"] = checks[-1]["name"] if checks and not checks[-1]["pass"] else phase
        # Probe retirement, even after a RED. Never touch pre-existing names.
        if gateway is not None and created_network:
            try:
                gateway_gone = not owned_container_scope or not gateway.docker(
                    "ps", "-aq", "--filter", "name=^/" + CONTAINER + "$", capture=True).stdout.strip()
                network_gone = not gateway.docker(
                    "network", "ls", "-q", "--filter", "name=^" + NETWORK + "$", capture=True).stdout.strip()
                receipt["scoped_retirement"] = bool(
                    gateway_gone and network_gone and all(not w[2].is_alive() for w in workers.values()))
            except Exception:
                receipt["scoped_retirement"] = False
    finally:
        os.chdir(cwd)
        receipt["checks_count"] = len(checks)
        receipt["checks_passed"] = sum(x["pass"] for x in checks)
        (out / "receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2) + "\n")
        print("R52_NATIVE_BACKEND_AUTH", json.dumps({
            "arch": a.arch, "pass": receipt["pass"], "checks_count": len(checks),
            "checks_passed": receipt["checks_passed"], "failed_check": receipt.get("failed_check"),
            "scoped_retirement": receipt["scoped_retirement"]}, sort_keys=True), flush=True)
    return 0 if receipt["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
