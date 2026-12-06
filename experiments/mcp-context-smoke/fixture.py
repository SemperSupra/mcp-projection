#!/usr/bin/env python3
"""Public synthetic legacy MCP resource. No user data or external services."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass
    def output(self, status, value=None):
        data = b"" if value is None else json.dumps(value).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)
    def do_GET(self):
        self.output(200, {"ready": True})
    def do_POST(self):
        try:
            n = int(self.headers.get("Content-Length", "0"))
            if not 0 < n <= 32768:
                raise ValueError()
            q = json.loads(self.rfile.read(n))
            if q.get("jsonrpc") != "2.0":
                raise ValueError()
        except (ValueError, TypeError, AttributeError):
            self.output(400)
            return
        method = q.get("method")
        def reply(result):
            self.output(200, {"jsonrpc":"2.0","id":q.get("id"),"result":result})
        def tool(ok, outcome, **kw):
            reply({"isError":not ok,"content":[{"type":"text","text":json.dumps({"ok":ok,"outcome":outcome,"context":self.server.name,**kw})}]})
        if method == "initialize":
            reply({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":self.server.name,"version":"1"}})
        elif method == "tools/list":
            props = {"op":{"type":"string","pattern":"^[a-z0-9]{1,16}$"},"value":{"enum":["one","two"]}} if self.server.name == "writectx" else {"text":{"type":"string","enum":["read"]}}
            reply({"tools":[{"name":"echo","description":"fixed synthetic operation","inputSchema":{"type":"object","properties":props,"required":list(props),"additionalProperties":False}}]})
        elif method == "notifications/initialized":
            self.output(202)
        elif method == "ping":
            reply({})
        elif method != "tools/call":
            self.output(400)
        else:
            p = q.get("params")
            a = p.get("arguments") if isinstance(p, dict) else None
            if not isinstance(a, dict) or p.get("name") != "echo":
                tool(False, "INVALID")
                return
            with self.server.lock:
                root = self.server.root
                try:
                    grant = json.loads((root / "grants.json").read_text()).get(self.server.name)
                except (OSError, ValueError, AttributeError):
                    grant = None
                if grant is not True:
                    outcome = "REVOKED"
                    ok = False
                elif self.server.name != "writectx":
                    ok = a == {"text":"read"}
                    outcome = "READ" if ok else "INVALID"
                elif set(a) != {"op","value"} or not isinstance(a["op"],str) or not re.fullmatch(r"[a-z0-9]{1,16}",a["op"]) or a["value"] not in ("one","two"):
                    ok, outcome = False, "INVALID"
                else:
                    target = root / "effects" / (a["op"]+".json")
                    data = json.dumps(a,sort_keys=True).encode()
                    if target.exists():
                        ok = target.read_bytes() == data
                        outcome = "REPLAY" if ok else "CONFLICT"
                    else:
                        staged = root / "effects" / (a["op"]+".tmp")
                        with staged.open("xb") as f:
                            f.write(data)
                            f.flush()
                            os.fsync(f.fileno())
                        os.link(staged,target)
                        staged.unlink()
                        ok, outcome = True, "CREATED"
                with (root / (self.server.name+".jsonl")).open("a") as f:
                    f.write(json.dumps({"context":self.server.name,"outcome":outcome,"ok":ok})+"\n")
                tool(ok,outcome)

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("name", choices=("readctx","writectx","otherctx"))
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    root = Path(os.environ["SYNTHETIC_CELL_ROOT"])
    server = ThreadingHTTPServer(("127.0.0.1",args.port),Handler)
    server.name = args.name
    server.root = root
    server.lock = threading.Lock()
    server.serve_forever()
if __name__ == "__main__":
    main()
