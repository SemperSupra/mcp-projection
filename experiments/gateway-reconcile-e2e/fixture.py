#!/usr/bin/env python3
"""HTTP MCP upstream wrapping EffectReceiver for R29 gateway E2E qualification."""
import argparse
import http.server
import json
from pathlib import Path
import signal
import sys
import threading

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "effect-owner-reconcile"))
from reconciler import EffectReceiver, ReceiverError

TOOL_SCHEMA = {
    "name": "reconcile_op",
    "description": "Execute bounded receiver epoch-fencing and effect-owner reconciliation action.",
    "inputSchema": {"type": "object", "properties": {"action": {"type": "string"}}, "required": ["action"]},
}


def dispatch(rx, args):
    action = args.get("action")
    if action == "admit":
        op = rx.admit_call(args["epoch"], args["op_id"])
        return {"ok": True, "status": op["status"], "generation": op["generation"]}
    if action == "client_cancel":
        op = rx.client_cancel(args["op_id"])
        return {"ok": True, "status": op["status"]}
    if action == "reconcile_owner":
        op = rx.reconcile_effect_owner(
            args["op_id"], args["checkpoint_id"], args["workset_id"],
            args["actor_id"], args["generation"], args["outcome"], args["owner_token"],
        )
        return {"ok": True, "status": op["status"], "outcome": op["outcome"]}
    if action == "advance_epoch":
        rx.advance_epoch(args["new_epoch"], args["new_generation"])
        return {"ok": True, "epoch": rx.state["epoch"], "generation": rx.state["generation"]}
    if action == "can_release":
        return {"ok": True, "releasable": rx.can_release_compute(args["process_stopped"])}
    raise ReceiverError("UNKNOWN_ACTION", f"unknown action {action}")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--state-file", required=True)
    ap.add_argument("--owner-digest", required=True)
    ap.add_argument("--port", type=int, default=39102)
    ns = ap.parse_args()

    rx = EffectReceiver(Path(ns.state_file), ns.owner_digest)
    lock = threading.Lock()
    stop_event = threading.Event()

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
                self._send(200, {"ok": True})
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
                    "serverInfo": {"name": "reconcile-e2e", "version": "0.1.0"},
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
                self._send(200, {"jsonrpc": "2.0", "id": ident, "result": {"tools": [TOOL_SCHEMA]}})
                return
            if method != "tools/call":
                self._send(200, {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": "method not found"}})
                return
            args = q["params"]["arguments"]
            with lock:
                try:
                    res = dispatch(rx, args)
                    is_err = False
                except ReceiverError as exc:
                    res = {"ok": False, "code": exc.code}
                    is_err = True
            self._send(200, {"jsonrpc": "2.0", "id": ident, "result": {
                "content": [{"type": "text", "text": json.dumps(res, sort_keys=True)}],
                "isError": is_err,
            }})

    server = http.server.ThreadingHTTPServer(("127.0.0.1", ns.port), Handler)
    server.daemon_threads = True
    server.timeout = 0.2
    signal.signal(signal.SIGTERM, lambda *_: stop_event.set())
    signal.signal(signal.SIGINT, lambda *_: stop_event.set())
    try:
        while not stop_event.is_set():
            server.handle_request()
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
