#!/usr/bin/env python3
"""12-service x 5-tool (60 tools) synthetic MCP upstreams with EffectReceiver + pre-commit deadline."""
import argparse
import http.server
import json
from pathlib import Path
import signal
import sys
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "effect-owner-reconcile"))
from reconciler import EffectReceiver, ReceiverError

TOOL_NAMES = ("t1", "t2", "t3", "t4", "t5")


def make_handler(svc_name, rx, lock):
    tools = [
        {
            "name": name,
            "description": f"{svc_name} synthetic tool {name}",
            "inputSchema": {"type": "object", "properties": {"action": {"type": "string"}}, "additionalProperties": True},
        }
        for name in TOOL_NAMES
    ]

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _send(self, code, obj=None):
            raw = b"" if obj is None else json.dumps(obj, separators=(",", ":")).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            if raw:
                self.wfile.write(raw)

        def do_GET(self):
            if self.path == "/health":
                self._send(200, {"ok": True, "service": svc_name})
            else:
                self._send(404)

        def do_POST(self):
            if self.path != "/mcp":
                self._send(404)
                return
            n = int(self.headers.get("Content-Length", "0"))
            q = json.loads(self.rfile.read(n))
            method = q.get("method")
            ident = q.get("id")
            if method == "initialize":
                self._send(200, {"jsonrpc": "2.0", "id": ident, "result": {
                    "protocolVersion": "2025-06-18",
                    "serverInfo": {"name": svc_name, "version": "0.1.0"},
                    "capabilities": {"tools": {"listChanged": False}},
                }})
                return
            if method == "notifications/initialized":
                self._send(202)
                return
            if method == "ping":
                self._send(200, {"jsonrpc": "2.0", "id": ident, "result": {}})
                return
            if method == "tools/list":
                self._send(200, {"jsonrpc": "2.0", "id": ident, "result": {"tools": tools}})
                return
            if method != "tools/call":
                self._send(200, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}})
                return
            tname = q["params"]["name"]
            args = q["params"].get("arguments") or {}
            if tname not in TOOL_NAMES:
                self._send(200, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32602, "message": "unknown tool"}})
                return
            is_err = False
            with lock:
                if tname == "t5" and args.get("action") in ("admit", "client_cancel", "reconcile_owner", "advance_epoch"):
                    try:
                        act = args["action"]
                        if act == "admit":
                            deadline_ns = args.get("deadline_ns")
                            if deadline_ns is not None and time.time_ns() >= int(deadline_ns):
                                raise ReceiverError("DEADLINE_EXCEEDED", "pre-commit deadline exceeded")
                            op = rx.admit_call(args["epoch"], args["op_id"])
                            res = {"ok": True, "service": svc_name, "tool": tname, "status": op["status"]}
                        elif act == "client_cancel":
                            op = rx.client_cancel(args["op_id"])
                            res = {"ok": True, "service": svc_name, "tool": tname, "status": op["status"]}
                        elif act == "reconcile_owner":
                            op = rx.reconcile_effect_owner(
                                args["op_id"], args["checkpoint_id"], args["workset_id"],
                                args["actor_id"], args["generation"], args["outcome"], args["owner_token"],
                            )
                            res = {"ok": True, "service": svc_name, "tool": tname, "status": op["status"]}
                        elif act == "advance_epoch":
                            rx.advance_epoch(args["new_epoch"], args["new_generation"])
                            res = {"ok": True, "service": svc_name, "epoch": rx.state["epoch"]}
                    except ReceiverError as exc:
                        res = {"ok": False, "code": exc.code, "service": svc_name}
                        is_err = True
                else:
                    res = {"ok": True, "service": svc_name, "tool": tname}
            self._send(200, {"jsonrpc": "2.0", "id": ident, "result": {
                "content": [{"type": "text", "text": json.dumps(res, sort_keys=True)}],
                "isError": is_err,
            }})

    return Handler


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--work-dir", required=True)
    ap.add_argument("--owner-digest", required=True)
    ns = ap.parse_args()

    work = Path(ns.work_dir)
    rx = EffectReceiver(work / "receiver.json", ns.owner_digest)
    lock = threading.Lock()
    stop_event = threading.Event()
    servers = []
    threads = []
    for idx in range(1, 13):
        svc = f"svc{idx:02d}"
        srv = http.server.ThreadingHTTPServer(("127.0.0.1", 39300 + idx), make_handler(svc, rx, lock))
        srv.daemon_threads = True
        srv.timeout = 0.2
        servers.append(srv)

    def serve_one(srv):
        while not stop_event.is_set():
            srv.handle_request()

    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    for srv in servers:
        t = threading.Thread(target=serve_one, args=(srv,), daemon=True)
        t.start()
        threads.append(t)
    try:
        while not stop_event.is_set():
            time.sleep(0.2)
    finally:
        for srv in servers:
            srv.server_close()


if __name__ == "__main__":
    main()
