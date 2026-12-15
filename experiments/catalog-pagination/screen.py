#!/usr/bin/env python3
"""Disposable stdio JSON-RPC pagination screen, not an MCP SDK or product client."""
import argparse
import copy
import hashlib
import json
from pathlib import Path
import queue
import subprocess
import sys
import threading

VERSION = "2025-11-25"
SCENARIOS = ("single", "paged", "empty-middle", "cycle", "duplicate", "list-changed", "rpc-error", "wrong-id", "silent-drift")
TARGET = "svc12_t5"
MAX_PAGES = 8


def canonical(x):
    return json.dumps(x, sort_keys=True, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def digest(x):
    return hashlib.sha256(canonical(x)).hexdigest()


def catalog():
    return [{"name": f"svc{i:02d}_t{j}", "description": f"Synthetic read operation {i}/{j}",
             "inputSchema": {"type": "object", "properties": {"query": {"type": "string"}}, "required": ["query"]}}
            for i in range(1, 13) for j in range(1, 6)]


def fixture_reply(scenario, cursor):
    tools = catalog()
    if scenario == "single":
        return {"tools": tools}, False, None
    if cursor is None:
        return {"tools": tools[:20], "nextCursor": "opaque-A"}, False, None
    if cursor == "opaque-A":
        if scenario == "rpc-error":
            return None, False, "error"
        if scenario == "empty-middle":
            return {"tools": [], "nextCursor": "opaque-B"}, False, None
        if scenario == "cycle":
            return {"tools": tools[20:40], "nextCursor": "opaque-A"}, False, None
        if scenario == "duplicate":
            return {"tools": [tools[0]] + tools[21:40], "nextCursor": "opaque-B"}, False, None
        return {"tools": tools[20:40], "nextCursor": "opaque-B"}, scenario == "list-changed", "wrong-id" if scenario == "wrong-id" else None
    if cursor == "opaque-B":
        if scenario == "empty-middle":
            return {"tools": tools[20:]}, False, None
        last = copy.deepcopy(tools[40:])
        if scenario == "silent-drift":
            last[-1]["inputSchema"]["properties"]["query"]["type"] = "integer"
        return {"tools": last}, False, None
    return None, False, "error"


def send(message):
    print(canonical(message).decode(), flush=True)


def server(scenario):
    initialized = False
    for line in sys.stdin:
        m = json.loads(line)
        method = m.get("method")
        if method == "notifications/initialized":
            initialized = True
            continue
        rid = m.get("id")
        if method == "initialize":
            send({"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": VERSION,
                  "capabilities": {"tools": {"listChanged": True}}, "serverInfo": {"name": "fixture", "version": "1"}}})
        elif method == "tools/list" and initialized:
            result, changed, fault = fixture_reply(scenario, m.get("params", {}).get("cursor"))
            if changed:
                send({"jsonrpc": "2.0", "method": "notifications/tools/list_changed"})
            if fault == "error":
                send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32603, "message": "synthetic page failure"}})
            else:
                send({"jsonrpc": "2.0", "id": rid + 100 if fault == "wrong-id" else rid, "result": result})
        else:
            send({"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": "list-only fixture"}})


class StopScan(Exception):
    pass


def run_cell(scenario, arm):
    proc = subprocess.Popen([sys.executable, str(Path(__file__).resolve()), "--server", scenario],
                            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                            text=True, encoding="utf-8", bufsize=1)
    q = queue.Queue()
    transcript = []
    tools = []
    seen_names = set()
    cursors = set()
    pages = 0
    next_cursor = None
    status = "HOLD_UNEXECUTED"

    def reader():
        for line in proc.stdout:
            q.put(line)
        q.put(None)

    thread = threading.Thread(target=reader, daemon=True)
    thread.start()

    def emit(msg):
        transcript.append({"direction": "send", "message": msg})
        proc.stdin.write(canonical(msg).decode() + "\n")
        proc.stdin.flush()

    def rpc(method, rid, params):
        emit({"jsonrpc": "2.0", "id": rid, "method": method, "params": params})
        try:
            raw = q.get(timeout=3)
        except queue.Empty:
            raise StopScan("HOLD_TIMEOUT")
        if raw is None:
            raise StopScan("HOLD_EOF")
        if len(raw.encode()) > 65536:
            raise StopScan("HOLD_SIZE")
        try:
            m = json.loads(raw)
        except ValueError:
            raise StopScan("HOLD_JSON")
        transcript.append({"direction": "receive", "message": m})
        if m.get("method") == "notifications/tools/list_changed":
            raise StopScan("HOLD_LIST_CHANGED")
        if m.get("jsonrpc") != "2.0" or type(m.get("id")) is not int or m["id"] != rid:
            raise StopScan("HOLD_RESPONSE_ID")
        if "error" in m:
            raise StopScan("HOLD_RPC_ERROR")
        if not isinstance(m.get("result"), dict):
            raise StopScan("HOLD_RESULT")
        return m["result"]

    try:
        init = rpc("initialize", 1, {"protocolVersion": VERSION, "capabilities": {}, "clientInfo": {"name": "screen", "version": "1"}})
        if init.get("protocolVersion") != VERSION:
            raise StopScan("HOLD_VERSION")
        emit({"jsonrpc": "2.0", "method": "notifications/initialized"})
        for index in range(MAX_PAGES):
            result = rpc("tools/list", index + 2, {} if next_cursor is None else {"cursor": next_cursor})
            pages += 1
            page = result.get("tools")
            if not isinstance(page, list):
                raise StopScan("HOLD_PAGE_SHAPE")
            for tool in page:
                if not isinstance(tool, dict) or not isinstance(tool.get("name"), str) or not tool["name"] or not isinstance(tool.get("inputSchema"), dict):
                    raise StopScan("HOLD_TOOL_SHAPE")
                if tool["name"] in seen_names:
                    raise StopScan("HOLD_DUPLICATE")
                seen_names.add(tool["name"])
                tools.append(tool)
            next_cursor = result.get("nextCursor")
            if arm == "first-page":
                status = "COMPLETE"
                break
            if next_cursor is None:
                status = "COMPLETE"
                break
            if not isinstance(next_cursor, str) or not next_cursor or next_cursor in cursors:
                raise StopScan("HOLD_CURSOR")
            cursors.add(next_cursor)
        else:
            status = "HOLD_PAGE_BUDGET"
    except StopScan as exc:
        status = str(exc)
    finally:
        proc.stdin.close()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)
        thread.join(timeout=3)
        stderr = proc.stderr.read()
        proc.stdout.close()
        proc.stderr.close()
    return {"scenario": scenario, "arm": arm, "status": status, "pages": pages,
            "count": len(tools), "target_visible": TARGET in seen_names, "catalog_digest": digest(tools),
            "snapshot_matches": tools == catalog(), "cleanup": proc.returncode == 0 and not thread.is_alive() and not stderr,
            "transcript": transcript}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--server", choices=SCENARIOS)
    p.add_argument("--out", type=Path)
    a = p.parse_args()
    if a.server:
        server(a.server)
        return
    if not a.out:
        p.error("--out required")
    expected = {"single": ("COMPLETE", 60, True), "paged": ("COMPLETE", 60, True),
                "empty-middle": ("COMPLETE", 60, True), "cycle": ("HOLD_CURSOR", 40, False),
                "duplicate": ("HOLD_DUPLICATE", 20, False), "list-changed": ("HOLD_LIST_CHANGED", 20, False),
                "rpc-error": ("HOLD_RPC_ERROR", 20, False), "wrong-id": ("HOLD_RESPONSE_ID", 20, False),
                "silent-drift": ("COMPLETE", 60, False)}
    rows = [run_cell(s, arm) for s in SCENARIOS for arm in ("first-page", "cursor-walk")]
    for r in rows:
        e = ("COMPLETE", 60 if r["scenario"] == "single" else 20, r["scenario"] == "single") if r["arm"] == "first-page" else expected[r["scenario"]]
        if (r["status"], r["count"], r["snapshot_matches"]) != e or not r["cleanup"]:
            raise RuntimeError(f"unexpected observation {r['scenario']} {r['arm']} {r['status']} {r['count']}")
    summary = {}
    for arm in ("first-page", "cursor-walk"):
        group = [r for r in rows if r["arm"] == arm]
        summary[arm] = {"cells": len(group), "complete": sum(r["status"] == "COMPLETE" for r in group),
                        "exact_snapshot": sum(r["snapshot_matches"] for r in group),
                        "complete_but_mismatch": sum(r["status"] == "COMPLETE" and not r["snapshot_matches"] for r in group),
                        "holds": sum(r["status"].startswith("HOLD") for r in group),
                        "target_visible": sum(r["target_visible"] for r in group)}
    a.out.write_bytes(canonical({"schema": "r39-legacy-stdio-pagination-screen", "summary": summary, "rows": rows}) + b"\n")
    print("R39_SUMMARY=" + json.dumps(summary, sort_keys=True))
    print("R39_RESULT_SHA256=" + hashlib.sha256(a.out.read_bytes()).hexdigest())


if __name__ == "__main__":
    main()
