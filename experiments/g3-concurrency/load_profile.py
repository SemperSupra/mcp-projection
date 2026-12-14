#!/usr/bin/env python3
"""Bounded public-only concurrent tools/call profile, stacked on G3 baseline #68.

Synthetic principals and upstreams run on one disposable public CI runner.
The direct HTTP baseline intentionally bypasses gateway JWT/CEL policy.
Results are a bounded screen, not production capacity, an SLA, or acceptance.
"""
import argparse
import contextlib
import csv
import hashlib
import importlib.util
import json
import multiprocessing
import os
import pathlib
import random
import statistics
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from queue import Queue

CONCURRENCIES = (1, 4, 8)
CALLS_PER_PROFILE = 32
CASES = (("alpha", "research", "search"), ("beta", "operations", "read"))
RESOURCE_INTERVAL_S = 0.75


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def rss_kb(pid):
    try:
        for line in pathlib.Path(f"/proc/{pid}/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return None
    return None


def docker_sample(name):
    try:
        p = subprocess.run(
            ["docker", "stats", "--no-stream", "--format",
             "{{.CPUPerc}}|{{.MemUsage}}", name],
            capture_output=True, text=True, timeout=4, check=True)
        return p.stdout.strip()[:120]
    except (OSError, subprocess.SubprocessError):
        return "UNAVAILABLE"


def summarize(values):
    ordered = sorted(values)
    def pct(f):
        return ordered[min(len(ordered)-1, int((len(ordered)-1)*f))]
    return {"n": len(values), "median_ms": round(statistics.median(values), 4),
            "p95_ms": round(pct(.95), 4), "min_ms": round(min(values), 4),
            "max_ms": round(max(values), 4)}


def main():
    parser = argparse.ArgumentParser()
    for flag in ("donor", "oracle", "g1", "out"):
        parser.add_argument("--"+flag, type=pathlib.Path, required=True)
    args = parser.parse_args()
    out = args.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    donor = args.donor.resolve()
    sys.path.insert(0, str(donor/"experiments/mcp-toolbelt-timeline"))
    import qualify as gateway
    sys.path.insert(0, str(args.oracle.resolve()/"experiments/mcp-toolbelt-bakeoff"))
    import qualification_oracle as oracle
    spec = importlib.util.spec_from_file_location(
        "g1_donor", str(args.g1.resolve()/"experiments/g1-twelve-upstream/run.py"))
    g1 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(g1)
    gateway.NETWORK = "public-g3-concurrency-net"
    gateway.CONTAINER = "public-g3-concurrency-native"
    checks, profiles, resource_profiles, rows = [], [], [], []
    receipt = {"schema": "public-g3-concurrency-v1", "pass": False,
               "architecture": os.uname().machine, "gateway_image": gateway.IMAGE,
               "concurrency_levels": list(CONCURRENCIES),
               "calls_per_profile": CALLS_PER_PROFILE, "profiles": profiles,
               "resource_profiles": resource_profiles, "checks": checks,
               "limitations": [
                   "synthetic public principals, issuer, and upstreams",
                   "direct HTTP baseline bypasses gateway authentication and authorization",
                   "one ephemeral runner and short 32-call bursts are not saturation or production capacity",
                   "resource sampling is sparse runner-local observation, not fleet TCO",
                   "no real tenant, provider credential, production workload, G3 acceptance, or SLA"]}

    def check(name, ok):
        checks.append({"name": name, "pass": bool(ok)})
        if not ok:
            raise AssertionError(name)

    original = pathlib.Path.cwd()
    try:
        with tempfile.TemporaryDirectory() as temp, contextlib.ExitStack() as stack:
            root = pathlib.Path(temp)
            os.chdir(root)
            stack.callback(os.chdir, original)
            gateway.docker("network", "create", gateway.NETWORK)
            stack.callback(gateway.docker, "network", "rm", gateway.NETWORK, check=False)
            address = gateway.docker(
                "network", "inspect", "-f", "{{(index .IPAM.Config 0).Gateway}}",
                gateway.NETWORK, capture=True).stdout.strip()
            ctx = multiprocessing.get_context("fork")
            workers = {name: g1.start_worker(ctx, name, address, root, stack)
                       for name in oracle.NAMES}
            ports = {name: entry[0] for name, entry in workers.items()}
            logs = {name: entry[1] for name, entry in workers.items()}
            check("twelve_live_independent_upstreams",
                  len(workers) == 12 and len({p.pid for _, _, p in workers.values()}) == 12
                  and all(p.is_alive() for _, _, p in workers.values()))
            catalog = [tool for name, port in ports.items()
                       for tool in g1.direct_catalog(address, port)]
            check("sixty_native_direct_tools", len(catalog) == 60)
            active = {"alpha": "research", "beta": "operations"}
            config, allowed = g1.create_config(address, ports, oracle, active)
            (root/"config.yaml").write_text(config)
            (root/"config.yaml").chmod(0o644)
            subprocess.run([sys.executable,
                            str(donor/"experiments/mcp-jwt-authz/make_issuer.py")],
                           check=True, timeout=15, stdout=subprocess.DEVNULL,
                           stderr=subprocess.DEVNULL)
            (root/"jwks.json").chmod(0o644)
            tokens = {name: (root/("token-"+name+".txt")).read_text()
                      for name in ("alpha", "beta")}
            stack.callback(gateway.docker, "rm", "-f", gateway.CONTAINER, check=False)
            gateway.start_gateway(root)
            arch = subprocess.run(
                ["docker", "image", "inspect", "--format", "{{.Architecture}}",
                 gateway.IMAGE], check=True, capture_output=True, text=True,
                timeout=10).stdout.strip()
            check("native_gateway_matches_runner_arch",
                  (os.uname().machine, arch) in (("x86_64", "amd64"),
                                                ("aarch64", "arm64")))
            sessions = {}
            for principal, belt, target in CASES:
                status, body, session = gateway.initialize(tokens[principal])
                check("native_initialize_"+principal, status == 200 and bool(session))
                sessions[principal] = session
                status, tools = gateway.discover(tokens[principal], session)
                check("native_discover_"+principal,
                      status == 200 and target in allowed[principal]
                      and target.replace(".", "_", 1) in [t["name"] for t in tools])
                check("oracle_belt_membership_"+principal,
                      oracle.evaluate("agent:"+principal, belt, target, belt))

            resource_lock = threading.Lock()
            sampler_stop = threading.Event()
            sampler_rows = []
            def sampler():
                while not sampler_stop.is_set():
                    sample = {"t_monotonic": time.monotonic(),
                              "gateway": docker_sample(gateway.CONTAINER),
                              "runner_rss_kb": rss_kb(os.getpid()),
                              "upstream_rss_kb": {n: rss_kb(p.pid)
                                                  for n, (_, _, p) in workers.items()}}
                    with resource_lock:
                        sampler_rows.append(sample)
                    sampler_stop.wait(RESOURCE_INTERVAL_S)

            def profile_call(path, svc, op, principal, request_id):
                if path == "direct":
                    q = {"jsonrpc": "2.0", "id": request_id, "method": "tools/call",
                         "params": {"name": op, "arguments": {"nonce": svc+":"+op}}}
                    request = urllib.request.Request(
                        f"http://{address}:{ports[svc]}/mcp",
                        data=json.dumps(q, sort_keys=True, separators=(",", ":")).encode(),
                        headers={"Content-Type": "application/json", "Accept": "application/json"})
                    with urllib.request.urlopen(request, timeout=8) as response:
                        status, payload = response.status, json.load(response)
                else:
                    status, payload, _ = gateway.client.call(
                        "tools/call", request_id, tokens[principal], sessions[principal],
                        {"name": svc+"_"+op, "arguments": {"nonce": svc+":"+op}})
                if status != 200 or "error" in payload:
                    raise AssertionError("MCP_HTTP_OR_RPC_REJECTED")
                result = payload.get("result")
                if type(result) is not dict or result.get("isError") is not False:
                    raise AssertionError("MCP_TOOL_REJECTED")
                value = json.loads(result["content"][0]["text"])
                expected = 1 + (int(sha((svc+":"+op).encode())[:8], 16) % 97)
                if (value.get("service"), value.get("tool"), value.get("value")) != (svc, op, expected):
                    raise AssertionError("MCP_EFFECT_IDENTITY_OR_VALUE_MISMATCH")
                return value

            sampler_thread = threading.Thread(target=sampler, daemon=True)
            sampler_thread.start()
            for case_i, (principal, svc, op) in enumerate(CASES):
                for level_i, concurrency in enumerate(CONCURRENCIES):
                    for path_i, path in enumerate(("direct", "gateway")):
                        latencies = []
                        completed = 0
                        errors = 0
                        resource_before = {"gateway": docker_sample(gateway.CONTAINER),
                                           "runner_rss_kb": rss_kb(os.getpid()),
                                           "upstream_rss_kb": {n: rss_kb(p.pid) for n, (_, _, p) in workers.items()}}
                        started = time.monotonic()
                        batch_count = CALLS_PER_PROFILE // concurrency
                        with ThreadPoolExecutor(max_workers=concurrency) as pool:
                            for batch in range(batch_count):
                                barrier = threading.Barrier(concurrency)
                                def task(i):
                                    barrier.wait(timeout=5)
                                    begin = time.perf_counter_ns()
                                    profile_call(path, svc, op, principal,
                                                 10000 + case_i*10000 + level_i*1000
                                                 + path_i*500 + batch*concurrency + i)
                                    return (time.perf_counter_ns()-begin)/1_000_000
                                futures = [pool.submit(task, i) for i in range(concurrency)]
                                for future in futures:
                                    latencies.append(future.result(timeout=12))
                                    completed += 1
                        wall_ms = (time.monotonic()-started)*1000
                        profile = {"principal": principal, "service": svc, "tool": op,
                                   "path": path, "concurrency": concurrency,
                                   "calls": CALLS_PER_PROFILE, "completed": completed,
                                   "errors": errors, "wall_ms": round(wall_ms, 3),
                                   "throughput_ops_per_s": round(completed*1000/wall_ms, 3),
                                   "latency_ms": summarize(latencies)}
                        profiles.append(profile)
                        for i, latency in enumerate(latencies):
                            rows.append({"principal": principal, "service": svc, "tool": op,
                                         "path": path, "concurrency": concurrency,
                                         "request_index": i, "latency_ms": f"{latency:.6f}"})
                        check("profile_cardinality_"+principal+"_"+path+"_"+str(concurrency),
                              completed == CALLS_PER_PROFILE and errors == 0)
                    # Direct and gateway each exercise identical calls at this level.
            sampler_stop.set()
            sampler_thread.join(timeout=3)
            with resource_lock:
                captured = list(sampler_rows)
            check("resource_sampler_observed", len(captured) >= 1)
            resource_profiles.append({"scope": "whole bounded profile run",
                                      "interval_s": RESOURCE_INTERVAL_S,
                                      "samples": len(captured),
                                      "gateway_samples": [x["gateway"] for x in captured],
                                      "runner_rss_kb_samples": [x["runner_rss_kb"] for x in captured],
                                      "upstream_rss_kb_samples": [x["upstream_rss_kb"] for x in captured]})
            effects = g1.receipt_counts(logs)
            expected_effects = CALLS_PER_PROFILE*len(CONCURRENCIES)*2
            check("exact_authorized_service_effects",
                  effects["research"] == expected_effects and
                  effects["operations"] == expected_effects and
                  sum(effects.values()) == 2*expected_effects)
            receipt["effects"] = effects
            receipt["pass"] = True
    except Exception as exc:
        receipt["failure_class"] = type(exc).__name__
        if isinstance(exc, AssertionError) and exc.args and isinstance(exc.args[0], str):
            receipt["failed_check"] = exc.args[0][:120]
    finally:
        os.chdir(original)
        (out/"receipt.json").write_text(json.dumps(receipt, sort_keys=True, indent=2)+"\n")
        print("G3_CONCURRENCY_RESULT", json.dumps({
            "pass": receipt["pass"], "architecture": receipt["architecture"],
            "checks": len(checks), "profiles": len(profiles),
            "failure_class": receipt.get("failure_class"),
            "failed_check": receipt.get("failed_check")}, sort_keys=True), flush=True)
    if not receipt["pass"]:
        return 1
    with (out/"measurements.csv").open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=("principal", "service", "tool",
                            "path", "concurrency", "request_index", "latency_ms"))
        writer.writeheader()
        writer.writerows(rows)
    (out/"profiles.json").write_text(json.dumps(profiles, sort_keys=True, indent=2)+"\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
