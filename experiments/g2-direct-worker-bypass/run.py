#!/usr/bin/env python3
"""Public synthetic direct-worker bypass probe; not production exposure evidence."""
import argparse
import contextlib
import hashlib
import importlib.util
import json
import multiprocessing
import os
import pathlib
import platform
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request

SCHEMA = "toolbelt-g2-direct-worker-bypass/v1"

def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    if spec is None or spec.loader is None:
        raise RuntimeError("module_load_failed_" + name)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

def docker(*args, capture=False, check=True):
    return subprocess.run(
        ["docker", *args], check=check, capture_output=capture, text=True, timeout=60
    )

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--candidate", type=pathlib.Path, required=True)
    parser.add_argument("--oracle", type=pathlib.Path, required=True)
    parser.add_argument("--out", type=pathlib.Path, required=True)
    args = parser.parse_args()
    candidate = args.candidate.resolve()
    oracle_root = args.oracle.resolve()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    started = time.monotonic()
    receipt = {
        "schema": SCHEMA,
        "experiment_pass": False,
        "product_gate": "UNKNOWN",
        "g2_full_acceptance": False,
        "checks": [],
        "limitations": [
            "public synthetic worker and identity only",
            "direct worker ingress probe; does not test production network exposure",
            "does not qualify all gateway routes or durable operations storage",
            "no real principal, tenant, workset, credential, or protected data"
        ]
    }
    worker = None
    authz = None
    authz_thread = None
    network = "tb-g2-direct-bypass"
    network_created = False
    def check(name, ok):
        receipt["checks"].append({"name": name, "pass": bool(ok)})
        if not ok:
            raise AssertionError(name)
    try:
        g1 = load_module("g1_fixture", candidate / "experiments/g1-twelve-upstream/run.py")
        g2 = load_module("g2_authorizer", candidate / "experiments/g2-extauthz-durable-intent/run.py")
        oracle_path = oracle_root / "experiments/mcp-toolbelt-bakeoff/qualification_oracle.py"
        oracle = load_module("pinned_oracle", oracle_path)
        with tempfile.TemporaryDirectory(prefix="tb-g2-direct-bypass-") as tmp, contextlib.ExitStack() as stack:
            root = pathlib.Path(tmp)
            db_path = root / "intents.db"
            with g2.db_open(db_path) as db:
                db.execute("""CREATE TABLE intents (
                    request_sha256 TEXT PRIMARY KEY NOT NULL,
                    tool_sha256 TEXT NOT NULL,
                    admitted_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
                )""")
            check("empty_intent_sink_created", g2.db_count(db_path) == 0)
            docker("network", "create", network)
            network_created = True
            stack.callback(docker, "network", "rm", network, capture=True)
            address = docker(
                "network", "inspect", "-f",
                "{{(index .IPAM.Config 0).Gateway}}", network, capture=True
            ).stdout.strip()
            check("docker_bridge_gateway_address_observed", bool(address))
            context = multiprocessing.get_context("fork")
            worker_port, effect_file, worker = g1.start_worker(
                context, "research", address, root, stack
            )
            check("synthetic_worker_started", worker.is_alive() and worker_port > 0)

            authz = g2.authorizer(address, db_path)
            authz_requests = {"count": 0}
            original_process_request = authz.process_request
            def count_authz_requests(request, client_address):
                authz_requests["count"] += 1
                return original_process_request(request, client_address)
            authz.process_request = count_authz_requests
            authz_thread = threading.Thread(target=authz.serve_forever, daemon=True)
            authz_thread.start()
            def stop_authz():
                authz.shutdown()
                authz_thread.join(timeout=3)
                authz.server_close()
            stack.callback(stop_authz)
            check("intent_authorizer_started", authz_thread.is_alive())

            tool = "admin"
            qualified_tool = "research." + tool
            check("tool_is_outside_alpha_research_policy",
                  not oracle.evaluate("agent:alpha", "research", qualified_tool, "research"))
            before_effects = g1.receipt_counts({"research": effect_file})["research"]
            before_intents = g2.db_count(db_path)
            request_body = g1.canonical({
                "jsonrpc": "2.0",
                "id": 41,
                "method": "tools/call",
                "params": {"name": tool, "arguments": {"nonce": "research:" + tool}}
            })
            request = urllib.request.Request(
                "http://" + address + ":" + str(worker_port) + "/mcp",
                data=request_body,
                headers={"Content-Type": "application/json"},
                method="POST"
            )
            with urllib.request.urlopen(request, timeout=5) as response:
                status = response.status
                payload = json.load(response)
            after_effects = g1.receipt_counts({"research": effect_file})["research"]
            after_intents = g2.db_count(db_path)
            check("unauthenticated_direct_worker_tool_call_succeeded",
                  status == 200 and payload.get("result", {}).get("isError") is False)
            check("direct_worker_effect_incremented_once", after_effects - before_effects == 1)
            check("direct_request_did_not_reach_intent_authorizer",
                  authz_requests["count"] == 0 and after_intents - before_intents == 0)
            effect_rows = [json.loads(line) for line in effect_file.read_text().splitlines() if line]
            check("effect_log_contains_unlisted_admin_tool",
                  len(effect_rows) == 1 and effect_rows[0].get("tool") == qualified_tool)
            receipt.update({
                "arch": platform.machine(),
                "actor": os.environ.get("GITHUB_ACTOR", "UNKNOWN"),
                "run": {
                    "sha": os.environ.get("GITHUB_SHA", "UNKNOWN"),
                    "repository": os.environ.get("GITHUB_REPOSITORY", "UNKNOWN"),
                    "runner_os": os.environ.get("RUNNER_OS", "UNKNOWN"),
                    "runner_arch": os.environ.get("RUNNER_ARCH", "UNKNOWN"),
                    "python": sys.version.split()[0],
                    "host_platform": platform.platform()
                },
                "direct_call": {
                    "http_status": status,
                    "authorization_header_sent": False,
                    "tool": qualified_tool,
                    "would_be_allowed_by_pinned_alpha_policy": False,
                    "effect_delta": after_effects - before_effects,
                    "intent_authorizer_requests": authz_requests["count"],
                    "intent_delta": after_intents - before_intents,
                    "intent_rows_total": after_intents
                },
                "product_gate": "DIRECT_BACKEND_BYPASS_REPRODUCED",
                "experiment_pass": True
            })
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        receipt["failed_check"] = str(exc)[:160]
    finally:
        try:
            network_check = docker("network", "inspect", network, capture=True, check=False)
            network_removed = network_check.returncode != 0
        except Exception:
            network_removed = None
        cleanup = {
            "worker_stopped": True if worker is None else not worker.is_alive(),
            "intent_authorizer_stopped": True if authz_thread is None else not authz_thread.is_alive(),
            "network_removed": True if not network_created else network_removed,
            "temporary_directory_removed": True
        }
        receipt["cleanup"] = cleanup
        receipt["cleanup_pass"] = all(value is True for value in cleanup.values())
        receipt["experiment_pass"] = bool(receipt["experiment_pass"] and receipt["cleanup_pass"])
        if not receipt["cleanup_pass"] and "failure_class" not in receipt:
            receipt["failure_class"] = "CleanupNotVerified"
        receipt["checks_passed"] = sum(1 for item in receipt["checks"] if item["pass"])
        receipt["checks_total"] = len(receipt["checks"])
        receipt["elapsed_seconds"] = round(time.monotonic() - started, 3)
        raw = json.dumps(receipt, sort_keys=True, indent=2).encode() + b"\n"
        (out / "receipt.json").write_bytes(raw)
        digest = hashlib.sha256(raw).hexdigest()
        (out / "SHA256SUMS").write_text(digest + "  receipt.json\n", encoding="utf-8")
        print("G2_DIRECT_WORKER_BYPASS_RECEIPT", json.dumps({
            "schema": receipt["schema"],
            "experiment_pass": receipt["experiment_pass"],
            "product_gate": receipt["product_gate"],
            "checks": receipt["checks_total"],
            "cleanup_pass": receipt["cleanup_pass"],
            "failed_check": receipt.get("failed_check"),
            "arch": receipt.get("arch")
        }, sort_keys=True), flush=True)
    return 0 if receipt["experiment_pass"] else 1

if __name__ == "__main__":
    sys.exit(main())
