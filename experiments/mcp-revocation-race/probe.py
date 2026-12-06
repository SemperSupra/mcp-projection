#!/usr/bin/env python3
"""Collect raw event/file observations from the pinned gateway and resource."""
import argparse
from concurrent.futures import ThreadPoolExecutor
import hashlib
import itertools
import json
import os
from pathlib import Path
import platform
import time
import urllib.request
import make_issuer
from modern_mcp import rpc

CONTROL = "http://127.0.0.1:39102/control"
SEQ = itertools.count(1)


def control(action, **args):
    request = urllib.request.Request(CONTROL, data=json.dumps({"action": action, **args}).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=12) as response:
        value = json.load(response)
    if value.get("ok") is not True:
        raise RuntimeError("control failed")
    return value


def signed(sub, belt, client):
    now = int(time.time())
    return make_issuer.sign({"iss": "https://issuer.invalid/m1", "aud": "m1-synthetic-client", "sub": sub, "belt": belt, "client_id": client, "iat": now, "exp": now + 600})


def normalize(status, result):
    value = result.get("result", {})
    native = {}
    try:
        native = json.loads(value["content"][0]["text"])
    except (ValueError, KeyError, TypeError, IndexError):
        pass
    return {"http": status, "allowed": status == 200 and value.get("isError") is False and native.get("ok") is True,
            "outcome": native.get("outcome"), "native_context": native.get("context"),
            "rpc_error": "error" in result}


def direct_rpc(method, i, token, params=None, name=None):
    # Local preflight is explicitly unauthenticated and is never gateway evidence.
    target = params.get("name", "writectx_echo") if params else "writectx_echo"
    context = target.split("_")[0]
    port = {"readctx": 39101, "writectx": 39102, "otherctx": 39103}[context]
    p = dict(params or {})
    if "name" in p:
        p["name"] = "echo"
    query = {"jsonrpc": "2.0", "id": i, "method": method, "params": p}
    request = urllib.request.Request("http://127.0.0.1:%s/mcp" % port, data=json.dumps(query).encode(), headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        return response.status, json.load(response)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("output", type=Path)
    parser.add_argument("--direct-local", action="store_true")
    options = parser.parse_args()
    root = Path(os.environ["SYNTHETIC_CELL_ROOT"])
    invoke = direct_rpc if options.direct_local else rpc
    tokens = {"read": signed("alpha", "read", "context-a1"), "write": signed("alpha", "write", "context-a2"), "other": signed("beta", "other", "context-b1")}
    report = {"schema": "generic-mcp-revocation-race/1", "transport": "direct-local-preflight" if options.direct_local else "pinned-agentgateway-sessionless",
              "arch": platform.machine(), "python": platform.python_version(), "cases": [], "edge": [], "errors": []}

    def call(args, token=None, target="writectx_echo", header=None):
        status, result = invoke("tools/call", next(SEQ), token or tokens["write"], {"name": target, "arguments": args}, name=header or target)
        return normalize(status, result)

    def readers():
        return {key: call({"text": "read"}, tokens[key], target) for key, target in (("read", "readctx_echo"), ("other", "otherctx_echo"))}

    def observe(case):
        observed = control("observe")
        # Independent filesystem enumeration is separate from the resource report.
        files = []
        for path in sorted((root / "race-cells" / case / "effects").glob("*")):
            data = path.read_bytes()
            files.append({"name": path.name, "bytes": data.decode(), "sha256": hashlib.sha256(data).hexdigest()})
        return {"state": observed["state"], "events": observed["events"], "resource_files": observed["files"], "observed_files": files}

    def run_case(mode, name):
        case = mode + "-" + name
        control("reset", mode=mode, case=case)
        args = {"op": "op1", "value": "one", "generation": 1, "incarnation": "resource1", "principal": "alpha", "context": "context-a2"}
        row = {"mode": mode, "name": name, "requests": []}
        with ThreadPoolExecutor(max_workers=2) as pool:
            if name in ("revoke-before-effect", "aba-before-effect", "incarnation-before-effect"):
                control("arm", op="op1", phase="admitted")
                pending = pool.submit(call, args)
                control("wait", op="op1")
                row["reads_while_blocked"] = readers()
                if name == "incarnation-before-effect":
                    row["control_ack"] = control("replace")
                else:
                    row["control_ack"] = control("revoke")
                    if name == "aba-before-effect":
                        row["regrant_ack"] = control("regrant")
                row["reads_after_change"] = readers()
                control("release", op="op1")
                row["requests"].append(pending.result(timeout=12))
            elif name == "effect-before-revoke":
                control("arm", op="op1", phase="inside_commit")
                pending = pool.submit(call, args)
                control("wait", op="op1")
                revoke = pool.submit(control, "revoke")
                control("wait_event", event="revoke_requested")
                row["reads_while_blocked"] = readers()
                control("release", op="op1")
                row["requests"].append(pending.result(timeout=12))
                row["control_ack"] = revoke.result(timeout=12)
                row["reads_after_change"] = readers()
            elif name == "current-after-aba":
                control("revoke")
                control("regrant")
                row["requests"].append(call({**args, "generation": 3}))
            elif name == "current-after-replacement":
                control("replace")
                row["requests"].append(call({**args, "op": "op2", "incarnation": "resource2"}))
            elif name == "concurrent-exact-replay":
                control("arm", op="op1", phase="admitted")
                first = pool.submit(call, args)
                second = pool.submit(call, args)
                control("wait", op="op1", count=2)
                control("release", op="op1")
                row["requests"] = [first.result(timeout=12), second.result(timeout=12)]
            else:
                row["requests"].append(call(args))
                if name == "exact-replay":
                    row["requests"].append(call(args))
                elif name == "conflicting-replay":
                    row["requests"].append(call({**args, "value": "two"}))
                elif name == "wrong-context-replay":
                    row["requests"].append(call({**args, "context": "context-a1"}))
                elif name == "wrong-principal-replay":
                    row["requests"].append(call({**args, "principal": "beta"}))
                elif name == "revoked-replay":
                    row["control_ack"] = control("revoke")
                    row["requests"].append(call(args))
                elif name == "replaced-resource-replay":
                    row["control_ack"] = control("replace")
                    row["requests"].append(call(args))
        row.update(observe(case))
        report["cases"].append(row)

    try:
        cases = ("nominal", "revoke-before-effect", "aba-before-effect", "incarnation-before-effect", "effect-before-revoke",
                 "exact-replay", "conflicting-replay", "wrong-context-replay", "wrong-principal-replay", "revoked-replay",
                 "replaced-resource-replay", "current-after-aba", "current-after-replacement", "concurrent-exact-replay")
        for mode in ("cached", "serialized"):
            for name in cases:
                run_case(mode, name)
        if not options.direct_local:
            control("reset", mode="serialized", case="serialized-edge")
            args = {"op": "op1", "value": "one", "generation": 1, "incarnation": "resource1", "principal": "alpha", "context": "context-a2"}
            wrong = signed("beta", "write", "context-a2")
            prefix, signature = tokens["write"].rsplit(".", 1)
            forged = prefix + "." + ("A" if signature[0] != "A" else "B") + signature[1:]
            for label, token, header in (("cross-context", tokens["read"], None), ("wrong-token-principal", wrong, None), ("forged-token", forged, None), ("mismatched-header", tokens["write"], "readctx_echo")):
                before = observe("serialized-edge")
                result = call(args, token, header=header)
                after = observe("serialized-edge")
                report["edge"].append({"name": label, **result, "native_event_delta": len(after["events"]) - len(before["events"]), "effects": len(after["observed_files"])})
            status, response = rpc("tools/list", next(SEQ), tokens["write"])
            report["discovery_before"] = {"http": status, "names": sorted(t["name"] for t in response.get("result", {}).get("tools", []))}
            control("revoke")
            status, response = rpc("tools/list", next(SEQ), tokens["write"])
            report["discovery_after"] = {"http": status, "names": sorted(t["name"] for t in response.get("result", {}).get("tools", []))}
            report["discovery_old_name_invoke"] = call(args)
            report["edge_observations"] = observe("serialized-edge")
    except Exception as error:
        report["errors"].append({"type": type(error).__name__, "message": str(error)[:200]})
    finally:
        options.output.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return 1 if report["errors"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
