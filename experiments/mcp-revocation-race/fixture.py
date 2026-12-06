#!/usr/bin/env python3
"""Disposable loopback write resource; synthetic controls are not production APIs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

WAIT = 8
FIELDS = {"op", "value", "generation", "incarnation", "principal", "context"}


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode()


class Cell:
    def __init__(self, root):
        self.root = root
        self.lock = threading.Lock()
        self.event_lock = threading.Lock()
        self.gates_lock = threading.Lock()
        self.gates = {}
        self.events = []
        self.state = {"allowed": True, "generation": 1, "incarnation": "resource1"}
        self.mode = "serialized"
        self.case = "initial"
        self.directory = root / self.case
        self.directory.mkdir(parents=True, exist_ok=True)

    def event(self, kind, **details):
        with self.event_lock:
            item = {"seq": len(self.events) + 1, "event": kind, **details}
            self.events.append(item)
            return item

    def persist(self):
        path = self.directory / "state.json"
        temporary = self.directory / "state.tmp"
        with temporary.open("wb") as stream:
            stream.write(canonical(self.state))
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)

    def reset(self, args):
        name, mode = args.get("case"), args.get("mode")
        if not isinstance(name, str) or not re.fullmatch(r"[a-z0-9-]{1,60}", name) or mode not in ("cached", "serialized"):
            raise ValueError("bad reset")
        with self.lock:
            self.directory = self.root / name
            self.directory.mkdir(exist_ok=False)
            (self.directory / "effects").mkdir()
            self.mode, self.case = mode, name
            self.state = {"allowed": True, "generation": 1, "incarnation": "resource1"}
            with self.event_lock:
                self.events = []
            with self.gates_lock:
                self.gates = {}
            self.persist()
            self.event("reset", mode=mode, state=dict(self.state))
        return {"ok": True}

    def control(self, args):
        action = args.get("action")
        if action == "reset":
            return self.reset(args)
        if action == "arm":
            op, phase = args.get("op"), args.get("phase")
            if not isinstance(op, str) or not re.fullmatch(r"[a-z0-9]{1,16}", op) or phase not in ("admitted", "inside_commit"):
                raise ValueError("bad gate")
            with self.gates_lock:
                self.gates[op] = {"phase": phase, "arrivals": 0, "changed": threading.Condition(), "release": threading.Event()}
            return {"ok": True}
        if action in ("wait", "release"):
            with self.gates_lock:
                gate = self.gates[args["op"]]
            if action == "release":
                self.event("release_requested", op=args["op"])
                gate["release"].set()
                return {"ok": True}
            count = args.get("count", 1)
            if type(count) is not int or count not in (1, 2):
                raise ValueError("bad arrival count")
            with gate["changed"]:
                if not gate["changed"].wait_for(lambda: gate["arrivals"] >= count, timeout=WAIT):
                    raise TimeoutError("arrival timeout")
            return {"ok": True}
        if action == "wait_event":
            # The condition variable avoids a sleep-based assertion of ordering.
            event_name = args.get("event")
            with self.changed:
                if not self.changed.wait_for(lambda: any(e["event"] == event_name for e in self.events), timeout=WAIT):
                    raise TimeoutError("event timeout")
            return {"ok": True}
        if action in ("revoke", "regrant", "replace"):
            with self.changed:
                self.event(action + "_requested")
                self.changed.notify_all()
            with self.lock:
                if action == "replace":
                    # Preserve generation intentionally: incarnation is a separate fence.
                    self.state = {"allowed": True, "generation": 1, "incarnation": "resource2"}
                else:
                    self.state = {**self.state, "allowed": action == "regrant", "generation": self.state["generation"] + 1}
                self.persist()
                self.event(action + "_committed", state=dict(self.state))
            return {"ok": True, "state": dict(self.state)}
        if action == "observe":
            with self.lock:
                with self.event_lock:
                    events = list(self.events)
                files = []
                for path in sorted((self.directory / "effects").glob("*")):
                    data = path.read_bytes()
                    files.append({"name": path.name, "sha256": hashlib.sha256(data).hexdigest(), "bytes": data.decode()})
                return {"ok": True, "state": dict(self.state), "events": events, "files": files}
        raise ValueError("unknown control")

    def pause(self, op, phase):
        with self.gates_lock:
            gate = self.gates.get(op)
        if not gate or gate["phase"] != phase:
            return
        with gate["changed"]:
            self.event("barrier_arrived", op=op, phase=phase)
            gate["arrivals"] += 1
            gate["changed"].notify_all()
        if not gate["release"].wait(WAIT):
            self.event("barrier_timeout", op=op, phase=phase)
            raise TimeoutError("release timeout")
        self.event("barrier_released", op=op, phase=phase)

    def check(self, args):
        if not isinstance(args, dict) or set(args) != FIELDS:
            return "INVALID"
        if not isinstance(args["op"], str) or not re.fullmatch(r"[a-z0-9]{1,16}", args["op"]) or args["value"] not in ("one", "two"):
            return "INVALID"
        if type(args["generation"]) is not int or not isinstance(args["incarnation"], str):
            return "INVALID"
        if args["principal"] != "alpha":
            return "PRINCIPAL_DENIED"
        if args["context"] != "context-a2":
            return "CONTEXT_DENIED"
        if not self.state["allowed"]:
            return "REVOKED"
        if args["incarnation"] != self.state["incarnation"]:
            return "STALE_INCARNATION"
        if args["generation"] != self.state["generation"]:
            return "STALE_GENERATION"
        return None

    def execute(self, args):
        with self.lock:
            reason = self.check(args)
            if reason:
                self.event("denied", outcome=reason)
                return False, reason
            admission = dict(self.state)
            self.event("admitted", op=args["op"], binding=args, state=admission)
        self.pause(args["op"], "admitted")
        with self.lock:
            if self.mode == "serialized":
                reason = self.check(args)
                if reason:
                    self.event("denied", outcome=reason, op=args["op"], state=dict(self.state))
                    return False, reason
            self.event("commit_lock_acquired", op=args["op"], state=dict(self.state))
            self.pause(args["op"], "inside_commit")
            target = self.directory / "effects" / (args["op"] + ".json")
            data = canonical(args)
            if target.exists():
                ok = target.read_bytes() == data
                outcome = "REPLAY" if ok else "CONFLICT"
                self.event("replay_checked", op=args["op"], outcome=outcome)
                return ok, outcome
            temporary = self.directory / "effects" / (args["op"] + ".tmp")
            with temporary.open("xb") as stream:
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            os.link(temporary, target)
            temporary.unlink()
            self.event("effect_published", op=args["op"], sha256=hashlib.sha256(data).hexdigest(), admission=admission, current=dict(self.state))
            return True, "CREATED"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def output(self, status, value):
        data = canonical(value)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        self.output(200, {"ready": True})

    def do_POST(self):
        try:
            size = int(self.headers.get("Content-Length", "0"))
            if not 0 < size <= 32768:
                raise ValueError("bad size")
            query = json.loads(self.rfile.read(size))
            if self.path == "/control":
                self.output(200, self.server.cell.control(query))
                return
            if self.path != "/mcp" or query.get("jsonrpc") != "2.0":
                raise ValueError("bad request")
            method = query.get("method")
            if method == "initialize":
                result = {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "writectx", "version": "race1"}}
            elif method == "tools/list":
                props = {"op": {"type": "string"}, "value": {"enum": ["one", "two"]}, "generation": {"type": "integer"}, "incarnation": {"type": "string"}, "principal": {"type": "string"}, "context": {"type": "string"}}
                result = {"tools": [{"name": "echo", "description": "fixed synthetic file operation", "inputSchema": {"type": "object", "properties": props, "required": sorted(props), "additionalProperties": False}}]}
            elif method == "notifications/initialized":
                self.output(202, {})
                return
            elif method == "ping":
                result = {}
            elif method == "tools/call":
                params = query.get("params", {})
                if params.get("name") != "echo":
                    raise ValueError("unknown tool")
                ok, outcome = self.server.cell.execute(params.get("arguments"))
                result = {"isError": not ok, "content": [{"type": "text", "text": json.dumps({"ok": ok, "outcome": outcome, "context": "writectx"})}]}
            else:
                raise ValueError("unknown method")
            self.output(200, {"jsonrpc": "2.0", "id": query.get("id"), "result": result})
        except (ValueError, KeyError, TypeError, AttributeError) as error:
            self.output(400, {"error": type(error).__name__})
        except TimeoutError:
            self.output(500, {"error": "barrier-timeout"})


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("port", type=int)
    args = parser.parse_args()
    root = Path(os.environ["SYNTHETIC_CELL_ROOT"]) / "race-cells"
    root.mkdir()
    server = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    server.cell = Cell(root)
    server.cell.changed = threading.Condition()
    server.serve_forever()


if __name__ == "__main__":
    main()
