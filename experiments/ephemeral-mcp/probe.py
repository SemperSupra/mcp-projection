#!/usr/bin/env python3
"""Independent stdlib client for a bounded, public-synthetic MCP fixture."""
import argparse
import hashlib
import json
import os
import pathlib
import re
import signal
import socket
import statistics
import subprocess
import tempfile
import time
import urllib.error
import urllib.request

ROOT = pathlib.Path(__file__).resolve().parent
MARKER = "PUBLIC_SYNTHETIC_MCP_WORKER_OK"


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


HTTP = urllib.request.build_opener(NoRedirect())


def require(value, name):
    if not value:
        raise AssertionError(name)


def request(base, obj=None, *, raw=None, method="POST", path="/mcp", headers=None):
    data = raw if raw is not None else (json.dumps(obj).encode() if obj is not None else None)
    req = urllib.request.Request(base + path, data=data, method=method, headers={
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": "2025-11-25",
        **(headers or {}),
    })
    start = time.monotonic()
    try:
        with HTTP.open(req, timeout=4) as response:
            status, body = response.status, response.read(131072)
    except urllib.error.HTTPError as error:
        status, body = error.code, error.read(131072)
    return status, body, round((time.monotonic() - start) * 1000, 3)


def rpc(base, method, params=None, number=1):
    req = {"jsonrpc": "2.0", "id": number, "method": method}
    if params is not None:
        req["params"] = params
    status, body, elapsed = request(base, req)
    require(status == 200, method + ": HTTP status")
    result = json.loads(body)
    require(result["jsonrpc"] == "2.0" and result["id"] == number, method + ": correlation")
    return result, elapsed


def test_surface(base, external=False):
    checks = []

    def check(value, label):
        require(value, label)
        checks.append(label)

    def call(name, args, number=1):
        return rpc(base, "tools/call", {"name": name, "arguments": args}, number)[0]

    init, _ = rpc(base, "initialize", {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "independent-fixture-probe", "version": "1"}})
    check(init["result"]["protocolVersion"] == "2025-11-25", "initialize")
    check(request(base, {"jsonrpc": "2.0", "method": "notifications/initialized"})[0] == 202, "initialized")
    tools = rpc(base, "tools/list")[0]["result"]["tools"]
    check({t["name"] for t in tools} == {"worker_ping", "skill_fixture_resolve"}, "discover exact allowlist")
    check(all(t["inputSchema"]["additionalProperties"] is False for t in tools), "closed argument schema")
    check(call("worker_ping", {})["result"]["content"][0]["text"] == MARKER, "actual ping")
    hashes = {}
    for revision in ("v1", "v2"):
        expected = (ROOT / "fixtures" / ("skill-" + revision + ".txt")).read_bytes()
        digest = hashlib.sha256(expected).hexdigest()
        hashes[revision] = digest
        out = json.loads(call("skill_fixture_resolve", {"revision": revision, "expected_sha256": digest})["result"]["content"][0]["text"])
        check(out == {"revision": revision, "sha256": digest, "content": expected.decode(), "scope": "public-synthetic"}, "resolve " + revision)
    check(hashes["v1"] != hashes["v2"], "distinct source revisions")
    check(call("skill_fixture_resolve", {"revision": "v2", "expected_sha256": hashes["v1"]})["error"]["code"] == -32602, "stale digest denied")
    check(call("skill_fixture_resolve", {"revision": "missing", "expected_sha256": hashes["v1"]})["error"]["code"] == -32602, "missing fixture denied")
    check(call("skill_fixture_resolve", {"revision": "../v1", "expected_sha256": hashes["v1"]})["error"]["code"] == -32602, "path traversal denied")
    check(call("skill_fixture_resolve", {"revision": "v1", "expected_sha256": hashes["v1"], "path": "/tmp"})["error"]["code"] == -32602, "extra argument denied")
    check(call("skill_fixture_resolve", None)["error"]["code"] == -32602, "null resolver args denied")
    check(call("worker_ping", None)["error"]["code"] == -32602, "null ping args denied")
    check(call("worker_ping", {"command": "fixture"})["error"]["code"] == -32602, "unexpected args denied")
    check(call("execute", {})["error"]["code"] == -32602, "unknown tool denied")
    check(rpc(base, "unknown/method")[0]["error"]["code"] == -32601, "unknown method denied")
    for value, label in (("https://example.invalid", "foreign"), ("null", "opaque")):
        check(request(base, {"jsonrpc": "2.0", "id": 8, "method": "ping"}, headers={"Origin": value})[0] == 403, label + " Origin denied")
    empty_status, empty_body, _ = request(base, {"jsonrpc": "2.0", "id": 9, "method": "ping"}, headers={"Origin": ""})
    if empty_status == 403:
        check(True, "empty Origin denied")
        empty_origin = "DENIED"
    elif external and empty_status == 200:
        # A proxy may erase an empty header. The origin rejects any header
        # that reaches it; its exact correlated ping response with 200 is
        # evidence of changed end-to-end behavior, not an authorization PASS.
        require(json.loads(empty_body) == {"jsonrpc": "2.0", "id": 9, "result": {}}, "unexpected empty Origin response")
        empty_origin = "ABSENT_OR_NORMALIZED_END_TO_END_NOT_STRICT_REJECTION"
    else:
        raise AssertionError("empty Origin denied")
    check(request(base, raw=b"{")[0] == 200 and json.loads(request(base, raw=b"{")[1])["error"]["code"] == -32700, "malformed JSON denied")
    check(request(base, raw=b" " * 65537)[0] == 413, "oversize denied")
    latencies = []
    for number in range(100, 110):
        out, elapsed = rpc(base, "tools/call", {"name": "worker_ping", "arguments": {}}, number)
        require(out["result"]["content"][0]["text"] == MARKER, "repeated invocation")
        latencies.append(elapsed)
    checks.append("ten repeated calls")
    return {"checks": checks, "count": len(checks), "fixture_sha256": hashes, "calls": 10, "empty_origin_status": empty_status, "empty_origin_observation": empty_origin,
            "latency_median_ms": statistics.median(latencies), "latency_max_ms": max(latencies)}


def stop(process):
    if process is None:
        return
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGTERM)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            os.killpg(process.pid, signal.SIGKILL)
            process.wait(timeout=5)
    require(process.poll() is not None, "process teardown")


def run(worker, cloudflared=None):
    worker_process = tunnel = None
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    local = f"http://127.0.0.1:{port}"
    with tempfile.TemporaryDirectory() as temp:
        logfile = pathlib.Path(temp) / "tunnel.log"
        started = time.monotonic()
        worker_process = subprocess.Popen([worker, "--listen", f"127.0.0.1:{port}"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        try:
            for _ in range(80):
                require(worker_process.poll() is None, "worker premature exit")
                try:
                    if request(local, method="GET", path="/healthz")[0] == 200:
                        break
                except OSError:
                    pass
                time.sleep(0.05)
            else:
                raise AssertionError("worker readiness deadline")
            startup_ms = round((time.monotonic() - started) * 1000, 3)
            receipt = {"schema": "ephemeral-mcp-qualification/v1", "scope": "public-synthetic", "startup_ms": startup_ms,
                       "local": test_surface(local), "tunnel": "NOT_RUN",
                       "source_commit": os.getenv("QUALIFICATION_SHA", "local"),
                       "run_id": os.getenv("GITHUB_RUN_ID", "local"), "attempt": os.getenv("GITHUB_RUN_ATTEMPT", "local"),
                       "worker_sha256": hashlib.sha256(pathlib.Path(worker).read_bytes()).hexdigest()}
            if cloudflared:
                # The outer timeout is independent of request traffic. Never emit the random URL.
                tunnel_start = time.monotonic()
                with logfile.open("wb") as stream:
                    tunnel = subprocess.Popen(["timeout", "--signal=TERM", "--kill-after=5", "120s", cloudflared, "tunnel", "--no-autoupdate", "--protocol", "http2", "--url", local], cwd=temp, stdout=stream, stderr=subprocess.STDOUT, start_new_session=True)
                    remote = None
                    observed_url = False
                    http_status_counts = {}
                    network_error_counts = {}
                    deadline = time.monotonic() + 55
                    while time.monotonic() < deadline:
                        if tunnel.poll() is not None:
                            break
                        match = re.search(r"https://[a-z0-9-]+\.trycloudflare\.com\b", logfile.read_text(errors="replace"))
                        if match:
                            observed_url = True
                            candidate = match.group(0)
                            try:
                                status, body, _ = request(candidate, method="GET", path="/healthz")
                                key = str(status)
                                http_status_counts[key] = http_status_counts.get(key, 0) + 1
                                if status == 200 and json.loads(body) == {"status": "ok", "kind": "public-synthetic"}:
                                    remote = candidate
                                    break
                            except (OSError, ValueError) as exc:
                                reason = type(exc).__name__
                                network_error_counts[reason] = network_error_counts.get(reason, 0) + 1
                        time.sleep(0.5)
                    # Only fixed counters and categories leave this temporary log.
                    logs = logfile.read_text(errors="replace").lower()
                    diag = {"requested_protocol": "http2", "url_observed": observed_url, "http_status_counts": http_status_counts,
                            "network_error_counts": network_error_counts, "registered_connection_log": "registered tunnel connection" in logs,
                            "dns_error_log": "error looking up" in logs or "no such host" in logs,
                            "timeout_log": "i/o timeout" in logs or "handshake did not complete" in logs,
                            "process_alive": tunnel.poll() is None}
                    print("TUNNEL_READINESS_DIAGNOSTIC", json.dumps(diag, sort_keys=True))
                    receipt["tunnel_readiness"] = diag
                    require(remote is not None, "temporary tunnel readiness deadline or process exit")
                    receipt["tunnel_startup_ms"] = round((time.monotonic() - tunnel_start) * 1000, 3)
                    receipt["tunnel"] = test_surface(remote, external=True)
                    stop(tunnel)
                    tunnel = None
                    stop(worker_process)
                    worker_process = None
                    # Test the endpoint after stopping both processes, never confuse a provider error with an MCP success.
                    for _ in range(5):
                        try:
                            status, _, _ = request(remote, method="GET", path="/healthz")
                            if status != 200:
                                break
                        except OSError:
                            break
                        time.sleep(1)
                    else:
                        raise AssertionError("external endpoint still healthy after teardown")
                    receipt["external_health_after_teardown"] = "UNAVAILABLE_OBSERVED"
                    receipt["cloudflared_sha256"] = hashlib.sha256(pathlib.Path(cloudflared).read_bytes()).hexdigest()
            else:
                stop(worker_process)
                worker_process = None
            try:
                request(local, method="GET", path="/healthz")
            except OSError:
                receipt["local_health_after_teardown"] = "UNAVAILABLE_OBSERVED"
            else:
                raise AssertionError("local endpoint still reachable")
            return receipt
        finally:
            stop(tunnel)
            stop(worker_process)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--worker", required=True)
    parser.add_argument("--cloudflared")
    parser.add_argument("--output", required=True)
    args = parser.parse_args()
    try:
        result = run(str(pathlib.Path(args.worker).resolve()), str(pathlib.Path(args.cloudflared).resolve()) if args.cloudflared else None)
    except Exception as exc:
        # External URLs or response bodies must not leak via tracebacks.
        print("QUALIFICATION_FAILED", type(exc).__name__, str(exc) if isinstance(exc, AssertionError) else "sanitized")
        raise SystemExit(1)
    pathlib.Path(args.output).write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print("SYNTHETIC_MCP_QUALIFICATION_PASS", result["local"]["count"], "external", isinstance(result["tunnel"], dict))
